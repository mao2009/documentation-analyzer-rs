//! Evasion / protection checks (DOC201..DOC206 subset for P0).
//!
//! Trust model: the candidate tree's own contract is untrusted for CI.
//! Callers pass `--trusted-contract` (loaded from the merge base) as
//! `trusted`; this module diffs candidate vs trusted and flags relaxations.
//! Worktree-only runs without a trusted contract still get local checks
//! (protected paths touched, exception growth is P1).

use std::path::Path;

use documentation_contract::Contract;

use crate::git::FileChange;
use crate::{Diagnostic, Severity};

/// Compare the candidate contract against the trusted base contract.
pub fn check_against_trusted(
    _root: &Path,
    trusted: &Contract,
    candidate: &Contract,
    _changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    // DOC201: protected contract changed at all (informational; the actual
    // allow/deny is an Owner/CI decision, but the fact must be visible).
    // DOC202: severity relaxation heuristics — required sections removed,
    // required metadata removed, allowedStatuses widened, uniqueIds disabled,
    // allowEmptySections enabled.
    for tdt in &trusted.document_types {
        match candidate.document_type(&tdt.name) {
            None => diagnostics.push(Diagnostic {
                id: "DOC201".to_string(),
                severity: Severity::Error,
                message: format!("documentType '{0}' was removed from the contract", tdt.name),
                document_type: Some(tdt.name.clone()),
                path: "documentation.contract.json".to_string(),
                line: None,
                column: None,
                contract_ref: Some("protected: documentation.contract.json".to_string()),
                expected: Some("contract preserves documentTypes".to_string()),
                actual: Some(format!("'{}' removed", tdt.name)),
                remediation: Some("Restore the documentType or obtain Owner approval.".to_string()),
            }),
            Some(cdt) => {
                for req in &tdt.required_sections {
                    if !cdt.required_sections.iter().any(|s| s == req) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("required section '{req}' was removed from the contract"),
                        ));
                    }
                }
                for req in &tdt.required_metadata {
                    if !cdt.required_metadata.iter().any(|m| m == req) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("required metadata '{req}' was removed from the contract"),
                        ));
                    }
                }
                // allowedStatuses: any removal OR any addition is a policy
                // change. Same-size swaps previously bypassed this check.
                match (&tdt.allowed_statuses, &cdt.allowed_statuses) {
                    (Some(_t), None) => diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "allowedStatuses was removed (status check disabled)".to_string(),
                    )),
                    (Some(t), Some(c)) => {
                        for s in t {
                            if !c.contains(s) {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("status '{s}' was removed from allowedStatuses"),
                                ));
                            }
                        }
                        for s in c {
                            if !t.contains(s) {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("status '{s}' was added to allowedStatuses"),
                                ));
                            }
                        }
                    }
                    (None, _) => {}
                }
                if tdt.unique_ids && !cdt.unique_ids {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "uniqueIds was disabled".to_string(),
                    ));
                }
                if !tdt.allow_empty_sections && cdt.allow_empty_sections {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "allowEmptySections was enabled".to_string(),
                    ));
                }
                // filenamePattern / idPattern: removal or any change weakens
                // naming enforcement (patterns are owner-authored; textual
                // comparison is exact but never silent).
                for (label, t, c) in [
                    (
                        "filenamePattern",
                        &tdt.filename_pattern,
                        &cdt.filename_pattern,
                    ),
                    ("idPattern", &tdt.id_pattern, &cdt.id_pattern),
                ] {
                    if t != c {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!(
                                "{label} changed: {} -> {}",
                                t.as_deref().unwrap_or("(unset)"),
                                c.as_deref().unwrap_or("(unset)")
                            ),
                        ));
                    }
                }
                // bannedPlaceholders: shrinkage (fewer tokens) weakens the
                // check; explicit disable (`Some([])`) from a non-empty
                // policy is the weakest change of all. Trusted-unset means
                // defaults are enforced, so None -> Some([]) also weakens.
                match (&tdt.banned_placeholders, &cdt.banned_placeholders) {
                    (None, Some(c)) if c.is_empty() => diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "bannedPlaceholders was explicitly disabled".to_string(),
                    )),
                    (None, _) => {}
                    (Some(t), Some(c)) => {
                        for ph in t {
                            if !c.contains(ph) {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("banned placeholder '{ph}' was removed"),
                                ));
                            }
                        }
                    }
                    (Some(t), None) if !t.is_empty() => diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "bannedPlaceholders was reset to defaults".to_string(),
                    )),
                    (Some(_), None) => {}
                }
                // allowedSections: additions widen what may appear; removals
                // narrow (allowed). Removing the allowlist entirely
                // (Some -> None) disables the check and must flag.
                match (&tdt.allowed_sections, &cdt.allowed_sections) {
                    (Some(t), Some(c)) => {
                        for s in c {
                            if !t.contains(s) {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("allowedSections gained '{s}'"),
                                ));
                            }
                        }
                    }
                    (Some(_), None) => diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "allowedSections was removed (section allowlist disabled)".to_string(),
                    )),
                    (None, _) => {}
                }
                // statusTransitions: added keys/targets or map removal widen
                // what transitions are permitted (neutering DOC104) and must
                // flag. Pure removals narrow the policy and stay silent.
                // A brand-new map (None -> Some) only restricts and stays
                // silent.
                match (&tdt.status_transitions, &cdt.status_transitions) {
                    (Some(t), Some(c)) => {
                        for (from, targets) in c {
                            match t.get(from) {
                                None => diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("statusTransitions gained source '{from}'"),
                                )),
                                Some(old) => {
                                    for tgt in targets {
                                        if !old.contains(tgt) {
                                            diagnostics.push(mk_relax(
                                                "DOC202",
                                                &tdt.name,
                                                format!(
                                                    "statusTransitions gained '{from} -> {tgt}'"
                                                ),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    (Some(_), None) => diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "statusTransitions was removed (transition checks disabled)".to_string(),
                    )),
                    (None, _) => {}
                }
                // sectionOrder: any change reorders enforcement.
                if tdt.section_order != cdt.section_order {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "sectionOrder changed".to_string(),
                    ));
                }
                // historical (ADR 0006): newly exempting a live type from
                // valueAssertions (and the orphan check) weakens
                // enforcement. Un-archiving (true -> false) only tightens
                // and stays silent.
                if !tdt.historical && cdt.historical {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &tdt.name,
                        "historical was enabled".to_string(),
                    ));
                }
                // paths: removed patterns narrow the match set, letting
                // previously classified files fall out of this type (onto
                // DOC010 or a weaker first-match type). Added patterns only
                // widen coverage and stay silent.
                for p in &tdt.paths {
                    if !cdt.paths.contains(p) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("paths pattern '{p}' was removed from documentType"),
                        ));
                    }
                }
                // sectionAliases: added aliases/canonicals widen what
                // satisfies a required section (DOC002 bypass). Removals
                // narrow acceptance and stay silent.
                for (canon, aliases) in &cdt.section_aliases {
                    match tdt.section_aliases.get(canon) {
                        None => diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("sectionAliases gained canonical '{canon}'"),
                        )),
                        Some(old) => {
                            for a in aliases {
                                if !old.contains(a) {
                                    diagnostics.push(mk_relax(
                                        "DOC202",
                                        &tdt.name,
                                        format!("sectionAliases gained alias '{a}' for '{canon}'"),
                                    ));
                                }
                            }
                        }
                    }
                }
                // exclude: added exclusions shrink the verified set (DOC203).
                for e in &cdt.exclude {
                    if !tdt.exclude.contains(e) {
                        diagnostics.push(Diagnostic {
                            id: "DOC203".to_string(),
                            severity: Severity::Error,
                            message: format!(
                                "contract relaxation for '{}': exclude pattern '{e}' was added",
                                tdt.name
                            ),
                            document_type: Some(tdt.name.clone()),
                            path: "documentation.contract.json".to_string(),
                            line: None,
                            column: None,
                            contract_ref: Some(
                                "protected: documentation.contract.json".to_string(),
                            ),
                            expected: Some("no new exclusions".to_string()),
                            actual: Some(format!("added '{e}'")),
                            remediation: Some(
                                "Remove the exclusion or obtain Owner approval.".to_string(),
                            ),
                        });
                    }
                }
            }
        }
    }
    // Added documentTypes: a new type can re-route first-match
    // classification to weaker rules or swallow DOC010 errors, so every
    // addition needs Owner approval (symmetric with DOC201 removals).
    for cdt in &candidate.document_types {
        if !trusted.document_types.iter().any(|t| t.name == cdt.name) {
            diagnostics.push(mk_relax(
                "DOC202",
                &cdt.name,
                format!("documentType '{}' was added to the contract", cdt.name),
            ));
        }
    }
    // Order: classification is first-match-wins, so reordering surviving
    // types can re-route files to weaker rules. Pure appends of new types
    // keep the surviving order and stay silent here (the addition above
    // already flags them).
    {
        let t_order: Vec<&str> = trusted
            .document_types
            .iter()
            .filter(|t| candidate.document_type(&t.name).is_some())
            .map(|t| t.name.as_str())
            .collect();
        let c_order: Vec<&str> = candidate
            .document_types
            .iter()
            .filter(|c| trusted.document_type(&c.name).is_some())
            .map(|c| c.name.as_str())
            .collect();
        if t_order != c_order {
            diagnostics.push(mk_relax(
                "DOC202",
                "documentTypes",
                format!(
                    "documentType order changed: {} -> {}",
                    t_order.join(", "),
                    c_order.join(", ")
                ),
            ));
        }
    }
    // DOC202: removed changeRequirements (obligation dropped) and per-rule
    // weakening (narrower triggers, weaker required change).
    for req in &trusted.change_requirements {
        match candidate
            .change_requirements
            .iter()
            .find(|c| c.id == req.id)
        {
            None => diagnostics.push(mk_relax(
                "DOC202",
                &req.id,
                format!(
                    "changeRequirement '{}' was removed from the contract",
                    req.id
                ),
            )),
            Some(c) => {
                // Narrower `when` triggers fewer obligations: any removed
                // trigger pattern weakens the rule.
                for p in &req.when.paths {
                    if !c.when.paths.contains(p) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &req.id,
                            format!("changeRequirement '{}' trigger '{p}' was removed", req.id),
                        ));
                    }
                }
                // Weaker `require.change`: added-or-modified > modified >
                // added in obligation strength for existing files.
                if change_strength(&c.require.change) < change_strength(&req.require.change) {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &req.id,
                        format!(
                            "changeRequirement '{}' change weakened: {} -> {}",
                            req.id, req.require.change, c.require.change
                        ),
                    ));
                }
                // Any change of the required documentType (drop, swap to a
                // weaker-but-existing type, or untyped-to-typed) changes the
                // satisfying file set; strictness cannot be compared locally
                // so every change flags (fail-closed, Owner approves).
                if req.require.document_type != c.require.document_type {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &req.id,
                        format!(
                            "changeRequirement '{}' required documentType changed: {} -> {}",
                            req.id,
                            req.require.document_type.as_deref().unwrap_or("(paths)"),
                            c.require.document_type.as_deref().unwrap_or("(paths)")
                        ),
                    ));
                }
                for p in &req.require.paths {
                    if !c.require.paths.contains(p) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &req.id,
                            format!(
                                "changeRequirement '{}' required path '{p}' was removed",
                                req.id
                            ),
                        ));
                    }
                }
            }
        }
    }
    // DOC202: valueAssertions (ADR 0006). Removing an assertion drops a
    // value-consistency obligation. Any source/claim edit changes what is
    // verified, so every change flags (fail-closed, Owner approves).
    // Adding assertions only tightens and stays silent.
    for a in &trusted.value_assertions {
        match candidate.value_assertions.iter().find(|c| c.id == a.id) {
            None => diagnostics.push(mk_relax(
                "DOC202",
                &a.id,
                format!("valueAssertion '{}' was removed from the contract", a.id),
            )),
            Some(c) => {
                if c != a {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        &a.id,
                        format!("valueAssertion '{}' source/claim changed", a.id),
                    ));
                }
            }
        }
    }
    // DOC202: freshness (ADR 0007). Enabling either check or widening
    // entryPoints only adds diagnostics (tightening, silent). Disabling a
    // previously enabled check or narrowing entryPoints weakens and flags.
    {
        let t = effective_freshness(trusted);
        let c = effective_freshness(candidate);
        if t.check_images && !c.check_images {
            diagnostics.push(mk_relax(
                "DOC202",
                "freshness",
                "freshness.checkImages was disabled".to_string(),
            ));
        }
        if t.orphan_enabled && !c.orphan_enabled {
            diagnostics.push(mk_relax(
                "DOC202",
                "freshness",
                "freshness.orphanDocuments was disabled".to_string(),
            ));
        }
        if t.orphan_enabled && c.orphan_enabled {
            for ep in &t.entry_points {
                if !c.entry_points.contains(ep) {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        "freshness",
                        format!("freshness.orphanDocuments entryPoint '{ep}' was removed"),
                    ));
                }
            }
        }
    }
    // DOC206 (error): removed protected.paths entries (protection dropped).
    for p in &trusted.protected.paths {
        if !candidate.protected.paths.iter().any(|c| c == p) {
            diagnostics.push(Diagnostic {
                id: "DOC206".to_string(),
                severity: Severity::Error,
                message: format!("protected path pattern '{p}' was removed from the contract"),
                document_type: None,
                path: "documentation.contract.json".to_string(),
                line: None,
                column: None,
                contract_ref: Some("protected.paths".to_string()),
                expected: Some("contract preserves protected.paths".to_string()),
                actual: Some(format!("'{p}' removed")),
                remediation: Some(
                    "Restore the protected path or obtain Owner approval.".to_string(),
                ),
            });
        }
    }
    // overDocumentation: raised budgets or added document types weaken
    // over-documentation suppression.
    match (&trusted.over_documentation, &candidate.over_documentation) {
        (Some(_), None) => diagnostics.push(mk_relax(
            "DOC202",
            "overDocumentation",
            "overDocumentation section was removed".to_string(),
        )),
        (Some(t), Some(c)) => {
            for (label, tv, cv) in [
                (
                    "maxBytesPerDocument",
                    t.max_bytes_per_document,
                    c.max_bytes_per_document,
                ),
                (
                    "maxSectionsPerDocument",
                    t.max_sections_per_document.map(|v| v as u64),
                    c.max_sections_per_document.map(|v| v as u64),
                ),
                (
                    "maxAddedDocuments",
                    t.max_added_documents.map(|v| v as u64),
                    c.max_added_documents.map(|v| v as u64),
                ),
            ] {
                if cv.unwrap_or(u64::MAX) > tv.unwrap_or(u64::MAX) {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        "overDocumentation",
                        format!(
                            "{label} raised: {} -> {}",
                            tv.map(|v| v.to_string()).as_deref().unwrap_or("(unset)"),
                            cv.map(|v| v.to_string()).as_deref().unwrap_or("(unset)")
                        ),
                    ));
                }
            }
            // allowedDocumentTypes: additions widen what passes, and
            // Some -> None drops the allowlist entirely (any type passes).
            // Removals narrow the allowed set and stay silent.
            match (&t.allowed_document_types, &c.allowed_document_types) {
                (Some(_), None) => diagnostics.push(mk_relax(
                    "DOC202",
                    "overDocumentation",
                    "allowedDocumentTypes was removed (any document type now passes)".to_string(),
                )),
                (Some(t), Some(c)) => {
                    for a in c {
                        if !t.contains(a) {
                            diagnostics.push(mk_relax(
                                "DOC202",
                                "overDocumentation",
                                format!("allowedDocumentTypes gained '{a}'"),
                            ));
                        }
                    }
                }
                (None, _) => {}
            }
        }
        (None, _) => {}
    }
    // DOC205: exception set comparison. Growth is the classic bypass, but
    // replacement at equal length (swap one exception for a broader one)
    // must also surface: any (diagnosticId, path) pair absent from trusted.
    for e in &candidate.exceptions {
        let known = trusted
            .exceptions
            .iter()
            .any(|t| t.diagnostic_id == e.diagnostic_id && t.path == e.path);
        if !known {
            diagnostics.push(Diagnostic {
                id: "DOC205".to_string(),
                severity: Severity::Error,
                message: format!(
                    "new exception '{}' for '{}' is not in the trusted contract",
                    e.diagnostic_id, e.path
                ),
                document_type: None,
                path: "documentation.contract.json".to_string(),
                line: None,
                column: None,
                contract_ref: Some("exceptions".to_string()),
                expected: Some("no unapproved exceptions".to_string()),
                actual: Some(format!("{}:{}", e.diagnostic_id, e.path)),
                remediation: Some(
                    "Remove the added exception or obtain Owner approval.".to_string(),
                ),
            });
        }
    }
}

/// Obligation strength ordering for `require.change` values.
fn change_strength(change: &str) -> u8 {
    match change {
        "added-or-modified" => 2,
        "modified" => 1,
        "added" => 0,
        _ => 0,
    }
}

/// Effective freshness policy with "absent means off" normalized, so a
/// missing `freshness` object compares equal to an explicitly all-off one.
struct EffectiveFreshness {
    check_images: bool,
    orphan_enabled: bool,
    entry_points: Vec<String>,
}

fn effective_freshness(contract: &Contract) -> EffectiveFreshness {
    match &contract.freshness {
        None => EffectiveFreshness {
            check_images: false,
            orphan_enabled: false,
            entry_points: Vec::new(),
        },
        Some(f) => EffectiveFreshness {
            check_images: f.check_images,
            orphan_enabled: f.orphan_documents.enabled,
            entry_points: f.orphan_documents.entry_points.clone(),
        },
    }
}

fn mk_relax(id: &str, doc_type: &str, what: String) -> Diagnostic {
    Diagnostic {
        id: id.to_string(),
        severity: Severity::Error,
        message: format!("contract relaxation for '{doc_type}': {what}"),
        document_type: Some(doc_type.to_string()),
        path: "documentation.contract.json".to_string(),
        line: None,
        column: None,
        contract_ref: Some("protected: documentation.contract.json".to_string()),
        expected: Some("contract not relaxed".to_string()),
        actual: Some(what),
        remediation: Some("Restore the rule or obtain Owner approval.".to_string()),
    }
}

/// Local worktree checks that need no trusted copy: flags direct edits of
/// protected paths inside the current diff so `check --base` surfaces them.
pub fn check_baseline_and_exceptions(
    _root: &Path,
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for c in changes {
        let protected_hit = contract.protected.paths.iter().any(|p| {
            glob::Pattern::new(p).is_ok_and(|pat| {
                pat.matches_with(
                    &c.path,
                    glob::MatchOptions {
                        case_sensitive: true,
                        require_literal_separator: true,
                        require_literal_leading_dot: false,
                    },
                )
            })
        });
        if protected_hit {
            diagnostics.push(Diagnostic {
                id: "DOC206".to_string(),
                severity: Severity::Error,
                message: format!(
                    "protected path '{}' was modified; CI must re-verify with the trusted contract",
                    c.path
                ),
                document_type: None,
                path: c.path.clone(),
                line: None,
                column: None,
                contract_ref: Some("protected.paths".to_string()),
                expected: Some("trusted-contract verification".to_string()),
                actual: Some("candidate modified protected path".to_string()),
                remediation: Some(
                    "Ensure CI validates this change against the base-revision contract."
                        .to_string(),
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn contract_with(change_reqs: serde_json::Value, protected: Vec<&str>) -> Contract {
        let protected: Vec<serde_json::Value> =
            protected.into_iter().map(serde_json::Value::from).collect();
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
            "changeRequirements": change_reqs,
            "protected": {"paths": protected}
        }))
        .unwrap()
    }

    fn change_req(id: &str) -> serde_json::Value {
        json!({
            "id": id,
            "when": {"paths": ["src/*.rs"]},
            "require": {"documentType": "guide", "change": "added-or-modified"}
        })
    }

    #[test]
    fn removed_change_requirement_emits_doc202() {
        let trusted = contract_with(
            json!([change_req("cr-keep"), change_req("cr-drop")]),
            vec![],
        );
        let candidate = contract_with(json!([change_req("cr-keep")]), vec![]);
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC202"
                && d.severity == Severity::Error
                && d.actual.as_deref().unwrap_or("").contains("cr-drop")),
            "expected DOC202 for cr-drop, got: {diags:?}"
        );
        assert!(
            diags
                .iter()
                .all(|d| !(d.id == "DOC202"
                    && d.actual.as_deref().unwrap_or("").contains("cr-keep"))),
            "kept requirement must not flag: {diags:?}"
        );
    }

    #[test]
    fn removed_protected_path_emits_doc206_error() {
        let trusted = contract_with(
            json!([]),
            vec!["documentation.contract.json", "docs/adr/*.md"],
        );
        let candidate = contract_with(json!([]), vec!["documentation.contract.json"]);
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC206"
                && d.severity == Severity::Error
                && d.message.contains("docs/adr/*.md")),
            "expected DOC206 error for removed protected path, got: {diags:?}"
        );
    }

    #[test]
    fn preserved_protections_emit_nothing() {
        let trusted = contract_with(
            json!([change_req("cr-1")]),
            vec!["documentation.contract.json"],
        );
        let candidate = contract_with(
            json!([change_req("cr-1")]),
            vec!["documentation.contract.json"],
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
        assert!(
            diags.iter().all(|d| d.id != "DOC202" && d.id != "DOC206"),
            "no relaxation expected, got: {diags:?}"
        );
    }

    fn adr_type(name: &str, mut patch: impl FnMut(&mut serde_json::Value)) -> serde_json::Value {
        let mut dt = json!({
            "name": name,
            "paths": ["docs/adr/*.md"],
            "requiredSections": ["Context"],
            "requiredMetadata": ["id"],
            "allowedStatuses": ["proposed", "accepted"],
            "uniqueIds": true
        });
        patch(&mut dt);
        dt
    }

    fn contracts(old_dt: serde_json::Value, new_dt: serde_json::Value) -> (Contract, Contract) {
        let mk = |dt: serde_json::Value| {
            serde_json::from_value(json!({
                "schemaVersion": 1,
                "documentTypes": [dt],
                "changeRequirements": [],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        (mk(old_dt), mk(new_dt))
    }

    fn doc202s(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags.iter().filter(|d| d.id == "DOC202").collect()
    }

    #[test]
    fn status_swap_same_size_is_flagged() {
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["allowedStatuses"] = json!(["proposed", "hacked"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).len() >= 2,
            "swap must flag removal + addition, got: {diags:?}"
        );
    }

    #[test]
    fn status_removal_and_addition_each_flagged() {
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["allowedStatuses"] = json!(["proposed"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("accepted")),
            "removal must flag, got: {diags:?}"
        );
        let (t2, c2) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["allowedStatuses"] = json!(["proposed", "accepted", "extra"]);
            }),
        );
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &t2, &c2, &[], &mut diags2);
        assert!(
            doc202s(&diags2)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("extra")),
            "addition must flag, got: {diags2:?}"
        );
    }

    #[test]
    fn identical_statuses_are_silent() {
        let (t, c) = contracts(adr_type("adr", |_| {}), adr_type("adr", |_| {}));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "identical contracts must be silent, got: {diags:?}"
        );
    }

    #[test]
    fn pattern_and_placeholder_weakening_flagged() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["filenamePattern"] = json!("^[0-9]+-.*\\.md$");
                dt["idPattern"] = json!("^ADR-[0-9]+$");
                dt["bannedPlaceholders"] = json!(["TODO", "FIXME"]);
            }),
            adr_type("adr", |dt| {
                dt["filenamePattern"] = json!("^.*\\.md$");
                dt["bannedPlaceholders"] = json!(["TODO"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        let hits = doc202s(&diags);
        assert!(
            hits.iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("filenamePattern")),
            "filenamePattern change must flag, got: {diags:?}"
        );
        assert!(
            hits.iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("idPattern")),
            "idPattern removal must flag, got: {diags:?}"
        );
        assert!(
            hits.iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("FIXME")),
            "placeholder removal must flag, got: {diags:?}"
        );
    }

    #[test]
    fn added_exclude_is_doc203() {
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["exclude"] = json!(["docs/adr/draft-*.md"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC203"),
            "added exclusion must be DOC203, got: {diags:?}"
        );
    }

    #[test]
    fn weakened_change_requirement_is_doc202() {
        let mk = |change: &str| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
                "changeRequirements": [{
                    "id": "cr",
                    "when": {"paths": ["src/*.rs"]},
                    "require": {"documentType": "guide", "change": change}
                }],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        let (t, c) = (mk("added-or-modified"), mk("added"));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("weakened")),
            "change weakening must flag, got: {diags:?}"
        );
    }

    #[test]
    fn overdoc_budget_raise_is_doc202() {
        let mk = |max: u64| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
                "changeRequirements": [],
                "protected": {"paths": []},
                "overDocumentation": {"maxAddedDocuments": max}
            }))
            .unwrap()
        };
        let (t, c) = (mk(2), mk(200));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("maxAddedDocuments")),
            "budget raise must flag, got: {diags:?}"
        );
    }

    #[test]
    fn exception_swap_at_equal_length_is_doc205() {
        let mk = |entries: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
                "changeRequirements": [],
                "protected": {"paths": []},
                "exceptions": entries
            }))
            .unwrap()
        };
        let t = mk(json!([{"diagnosticId": "DOC002", "path": "docs/a.md", "reason": "x"}]));
        let c = mk(json!([{"diagnosticId": "DOC002", "path": "docs/b.md", "reason": "x"}]));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC205"),
            "exception replacement must be DOC205, got: {diags:?}"
        );
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &t, &t, &[], &mut diags2);
        assert!(
            diags2.is_empty(),
            "identical exceptions must be silent, got: {diags2:?}"
        );
    }

    #[test]
    fn local_protected_touch_without_trusted_is_doc206_error() {
        let contract = contract_with(json!([]), vec!["documentation.contract.json"]);
        let changes = vec![crate::git::FileChange {
            path: "documentation.contract.json".to_string(),
            status: crate::git::ChangeStatus::Modified,
        }];
        let mut diags = Vec::new();
        check_baseline_and_exceptions(Path::new("."), &contract, &changes, &mut diags);
        assert!(
            diags
                .iter()
                .any(|d| d.id == "DOC206" && d.severity == Severity::Error),
            "expected DOC206 error, got: {diags:?}"
        );
    }

    #[test]
    fn allowed_sections_removal_is_doc202() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["allowedSections"] = json!(["Context", "Decision"]);
            }),
            adr_type("adr", |_| {}),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("allowedSections")),
            "allowedSections removal must flag, got: {diags:?}"
        );
    }

    #[test]
    fn status_transition_additions_are_doc202() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["statusTransitions"] = json!({"proposed": ["accepted"]});
            }),
            adr_type("adr", |dt| {
                dt["statusTransitions"] =
                    json!({"proposed": ["accepted"], "accepted": ["proposed"]});
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| {
                let a = d.actual.as_deref().unwrap_or("");
                a.contains("accepted -> proposed") || a.contains("gained source 'accepted'")
            }),
            "added transition must flag, got: {diags:?}"
        );
        let (_, c2) = contracts(
            adr_type("adr", |dt| {
                dt["statusTransitions"] = json!({"proposed": ["accepted"]});
            }),
            adr_type("adr", |_| {}),
        );
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &t, &c2, &[], &mut diags2);
        assert!(
            doc202s(&diags2).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("statusTransitions was removed")),
            "map removal must flag, got: {diags2:?}"
        );
    }

    #[test]
    fn narrowed_paths_pattern_is_doc202() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["paths"] = json!(["docs/*.md"]);
            }),
            adr_type("adr", |dt| {
                dt["paths"] = json!(["docs/ok-*.md"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("docs/*.md")),
            "removed paths pattern must flag, got: {diags:?}"
        );
    }

    #[test]
    fn widened_paths_pattern_is_silent() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["paths"] = json!(["docs/*.md"]);
            }),
            adr_type("adr", |dt| {
                dt["paths"] = json!(["docs/*.md", "extra/*.md"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "widening coverage is a tightening, must stay silent, got: {diags:?}"
        );
    }

    fn ordered_contract(names: &[&str]) -> Contract {
        let dts: Vec<serde_json::Value> = names
            .iter()
            .map(|n| {
                json!({
                    "name": n,
                    "paths": [format!("docs/{n}/*.md")],
                })
            })
            .collect();
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": dts,
            "changeRequirements": [],
            "protected": {"paths": []}
        }))
        .unwrap()
    }

    #[test]
    fn document_type_order_change_is_doc202() {
        let (t, c) = (
            ordered_contract(&["strict", "loose"]),
            ordered_contract(&["loose", "strict"]),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("order")),
            "reordered types must flag (first-match re-routing), got: {diags:?}"
        );
    }

    #[test]
    fn added_document_type_is_doc202() {
        let (t, c) = (
            ordered_contract(&["guide"]),
            ordered_contract(&["guide", "extra"]),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("'extra' was added")),
            "added documentType must flag, got: {diags:?}"
        );
        // Pure append preserves the relative order of surviving types.
        assert!(
            !doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("order")),
            "pure append must not also flag order, got: {diags:?}"
        );
    }

    #[test]
    fn require_document_type_swap_is_doc202() {
        let mk = |require: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [
                    {"name": "strict", "paths": ["docs/strict/*.md"]},
                    {"name": "weak", "paths": ["docs/*.md"]}
                ],
                "changeRequirements": [{
                    "id": "cr",
                    "when": {"paths": ["src/*.rs"]},
                    "require": require
                }],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        // Swap to a weaker-but-existing type: silent today, must flag.
        let (t, c) = (
            mk(json!({"documentType": "strict", "change": "added-or-modified"})),
            mk(json!({"documentType": "weak", "change": "added-or-modified"})),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("documentType")),
            "documentType swap must flag, got: {diags:?}"
        );
        // Untyped paths obligation gaining a type also changes the satisfied set.
        let (t2, c2) = (
            mk(json!({"paths": ["docs/*.md"], "change": "added-or-modified"})),
            mk(json!({"documentType": "weak", "change": "added-or-modified"})),
        );
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &t2, &c2, &[], &mut diags2);
        assert!(
            doc202s(&diags2).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("documentType")),
            "None -> Some documentType must flag, got: {diags2:?}"
        );
    }

    #[test]
    fn allowed_document_types_removal_is_doc202() {
        let mk = |allowed: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
                "changeRequirements": [],
                "protected": {"paths": []},
                "overDocumentation": {"allowedDocumentTypes": allowed}
            }))
            .unwrap()
        };
        let (t, c) = (mk(json!(["guide"])), mk(json!(null)));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("allowedDocumentTypes was removed")),
            "Some -> None allowlist must flag, got: {diags:?}"
        );
    }

    #[test]
    fn section_alias_addition_is_doc202() {
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["sectionAliases"] = json!({"Context": ["Ctx"]});
            }),
            adr_type("adr", |dt| {
                dt["sectionAliases"] = json!({"Context": ["Ctx", "Background"]});
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("Background")),
            "added alias must flag, got: {diags:?}"
        );
        // Removing an alias narrows acceptance (tightening): silent.
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &c, &t, &[], &mut diags2);
        assert!(
            diags2.is_empty(),
            "alias removal is a tightening, must stay silent, got: {diags2:?}"
        );
    }

    fn assertion(id: &str) -> serde_json::Value {
        json!({
            "id": id,
            "source": { "file": "api/openapi.json", "pointer": "/info/version" },
            "claim": {
                "documentType": "guide",
                "pattern": "API version:\\s*([0-9]+\\.[0-9]+\\.[0-9]+)"
            }
        })
    }

    fn full_contract(
        dt_patch: impl Fn(&mut serde_json::Value),
        assertions: serde_json::Value,
        freshness: serde_json::Value,
    ) -> Contract {
        let mut dt = json!({
            "name": "guide",
            "paths": ["docs/*.md"],
        });
        dt_patch(&mut dt);
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [dt],
            "changeRequirements": [],
            "protected": {"paths": []},
            "valueAssertions": assertions,
            "freshness": freshness
        }))
        .unwrap()
    }

    fn bare_contract() -> Contract {
        full_contract(|_| {}, json!([]), json!({}))
    }

    #[test]
    fn historical_enable_is_doc202_unarchive_is_silent() {
        let (t, c) = (
            full_contract(
                |dt| {
                    dt["historical"] = json!(false);
                },
                json!([]),
                json!({}),
            ),
            full_contract(
                |dt| {
                    dt["historical"] = json!(true);
                },
                json!([]),
                json!({}),
            ),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("historical was enabled")),
            "false -> true must flag, got: {diags:?}"
        );
        // Un-archiving only re-applies checks: silent.
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &c, &t, &[], &mut diags2);
        assert!(
            diags2.is_empty(),
            "true -> false is a tightening, must stay silent, got: {diags2:?}"
        );
    }

    #[test]
    fn removed_value_assertion_is_doc202() {
        let (t, c) = (
            full_contract(
                |_| {},
                json!([assertion("keep"), assertion("drop")]),
                json!({}),
            ),
            full_contract(|_| {}, json!([assertion("keep")]), json!({})),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("'drop' was removed")),
            "removed assertion must flag, got: {diags:?}"
        );
        assert!(
            !doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("'keep'")),
            "kept assertion must not flag, got: {diags:?}"
        );
    }

    #[test]
    fn added_value_assertion_is_silent() {
        let (t, c) = (
            bare_contract(),
            full_contract(|_| {}, json!([assertion("new")]), json!({})),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "adding an assertion only tightens, must stay silent, got: {diags:?}"
        );
    }

    #[test]
    fn any_assertion_source_or_claim_change_is_doc202() {
        let base = assertion("a");
        let variants: Vec<(&str, serde_json::Value)> = vec![
            (
                "source.file",
                json!({"id": "a", "source": { "file": "other.json", "pointer": "/info/version" }, "claim": base["claim"]}),
            ),
            (
                "source.pointer",
                json!({"id": "a", "source": { "file": "api/openapi.json", "pointer": "/other" }, "claim": base["claim"]}),
            ),
            (
                "source.format",
                json!({"id": "a", "source": { "file": "api/openapi.json", "pointer": "/info/version", "format": "yaml" }, "claim": base["claim"]}),
            ),
            (
                "claim.documentType",
                json!({"id": "a", "source": base["source"], "claim": { "documentType": "other", "pattern": base["claim"]["pattern"] }}),
            ),
            (
                "claim.pattern",
                json!({"id": "a", "source": base["source"], "claim": { "documentType": "guide", "pattern": "v([0-9]+)" }}),
            ),
            (
                "claim.match",
                json!({"id": "a", "source": base["source"], "claim": { "documentType": "guide", "pattern": base["claim"]["pattern"], "match": "every" }}),
            ),
        ];
        for (label, changed) in variants {
            // `match: every` explicit equals the default: silent.
            let t = full_contract(|_| {}, json!([base]), json!({}));
            let c = full_contract(|_| {}, json!([changed]), json!({}));
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
            if label == "claim.match" {
                assert!(
                    diags.is_empty(),
                    "explicit default match must stay silent, got: {diags:?}"
                );
            } else {
                assert!(
                    doc202s(&diags).iter().any(|d| d
                        .actual
                        .as_deref()
                        .unwrap_or("")
                        .contains("source/claim changed")),
                    "{label} change must flag (fail-closed), got: {diags:?}"
                );
            }
        }
        // Identical assertions stay silent.
        let t = full_contract(|_| {}, json!([assertion("a")]), json!({}));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &t, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "identical assertions must be silent, got: {diags:?}"
        );
    }

    #[test]
    fn freshness_disables_are_doc202_enables_are_silent() {
        let on = json!({
            "checkImages": true,
            "orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }
        });
        let off = json!({});
        // Disabling fires.
        let (t, c) = (
            full_contract(|_| {}, json!([]), on.clone()),
            full_contract(|_| {}, json!([]), off.clone()),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("checkImages was disabled")),
            "checkImages disable must flag, got: {diags:?}"
        );
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("orphanDocuments was disabled")),
            "orphan disable must flag, got: {diags:?}"
        );
        // Enabling only adds diagnostics: silent.
        let mut diags2 = Vec::new();
        check_against_trusted(Path::new("."), &c, &t, &[], &mut diags2);
        assert!(
            diags2.is_empty(),
            "enabling checks is a tightening, must stay silent, got: {diags2:?}"
        );
        // Absent freshness equals explicitly all-off.
        let absent: Contract = serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
            "changeRequirements": [],
            "protected": {"paths": []}
        }))
        .unwrap();
        let mut diags3 = Vec::new();
        check_against_trusted(
            Path::new("."),
            &absent,
            &full_contract(|_| {}, json!([]), off),
            &[],
            &mut diags3,
        );
        assert!(
            diags3.is_empty(),
            "absent vs all-off must compare equal, got: {diags3:?}"
        );
    }

    #[test]
    fn entry_point_narrowing_is_doc202_widening_is_silent() {
        let narrow = |from: serde_json::Value, to: serde_json::Value| {
            let (t, c) = (
                full_contract(|_| {}, json!([]), from),
                full_contract(|_| {}, json!([]), to),
            );
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
            diags
        };
        let diags = narrow(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
        );
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("AGENTS.md")),
            "narrowed entryPoints must flag, got: {diags:?}"
        );
        let diags = narrow(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }}),
        );
        assert!(
            diags.is_empty(),
            "widened entryPoints only tightens, must stay silent, got: {diags:?}"
        );
    }

    #[test]
    fn defaults_to_disabled_placeholders_is_doc202() {
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!([]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("explicitly disabled")),
            "None -> disabled must flag, got: {diags:?}"
        );
    }
}
