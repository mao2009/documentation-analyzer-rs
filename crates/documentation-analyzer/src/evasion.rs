//! Evasion / protection checks (DOC201..DOC206 subset for P0).
//!
//! Trust model: the candidate tree's own contract is untrusted for CI.
//! Callers pass `--trusted-contract` (loaded from the merge base) as
//! `trusted`; this module diffs candidate vs trusted and flags relaxations.
//! Worktree-only runs without a trusted contract still get local checks
//! (protected paths touched, exception growth is P1).

use std::path::Path;

use documentation_contract::{default_banned_placeholders, placeholder_key, Contract};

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
                // bannedPlaceholders: effective-set comparison. `None`
                // (missing/null) enforces the built-in defaults, so both
                // sides expand `None` via the canonical
                // `default_banned_placeholders` before comparing. Any token
                // present in the trusted effective set but absent from the
                // candidate effective set weakens the check (-> DOC202);
                // additions only tighten and stay silent. Explicit disable
                // (`Some([])` effective-empty from a non-empty trusted
                // effective set) is the weakest change of all and keeps its
                // historic single diagnostic. Equal effective sets --
                // including reordered or explicit-full-default lists -- stay
                // silent. Comparison keys both sides with the canonical
                // `placeholder_key` (contract crate), which implements
                // EXACTLY the engine rule (`contains_placeholder` in
                // rules.rs): all-ASCII-alpha tokens fold case, every other
                // token compares exactly. A blanket lowercase would call a
                // case-only swap of an exact-match token (e.g. TODO: ->
                // todo:) equal while enforcement differs. Messages keep the
                // trusted spelling.
                {
                    let t_eff = effective_banned_placeholders(&tdt.banned_placeholders);
                    let c_eff = effective_banned_placeholders(&cdt.banned_placeholders);
                    if c_eff.is_empty() && !t_eff.is_empty() {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            "bannedPlaceholders was explicitly disabled".to_string(),
                        ));
                    } else {
                        let c_keys: Vec<String> =
                            c_eff.iter().map(|s| placeholder_key(s)).collect();
                        for ph in &t_eff {
                            if !c_keys.contains(&placeholder_key(ph)) {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!("banned placeholder '{ph}' was removed"),
                                ));
                            }
                        }
                    }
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
                // paths: classification is first-match-wins, so ANY pattern
                // change on a surviving type can re-route files. Removals
                // narrow the match set, letting previously classified files
                // fall out of this type (onto DOC010 or a weaker
                // first-match type). Additions can steal files from a
                // stricter LATER type (an earlier type matching more wins
                // first), so additions flag too. This is deliberately
                // conservative (exact-string comparison, no glob-inclusion
                // solver): an addition that only matches already-unverified
                // files still flags and needs Owner approval.
                for p in &tdt.paths {
                    if !cdt.paths.contains(p) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("paths pattern '{p}' was removed from documentType"),
                        ));
                    }
                }
                for p in &cdt.paths {
                    if !tdt.paths.contains(p) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("paths pattern '{p}' was added to documentType"),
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
                // exclude: classification is first-match-wins, so ANY
                // exclude-set change on a surviving type can re-route
                // files. Added exclusions shrink the verified set (->
                // DOC203). Removed exclusions are NOT a pure tightening:
                // dropping an EARLIER type's exclusion lets that type win
                // first-match for files the trusted contract classified
                // under a stricter LATER type (-> DOC202). Exact-string
                // comparison only (no glob-inclusion solver): set-membership
                // in both directions, so a pure reorder of an identical
                // set stays silent. Added exclusions flag conservatively
                // even when they only remove already-unclassified files
                // (harmless yet still flagged; Owner approval clears it).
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
                for e in &tdt.exclude {
                    if !cdt.exclude.contains(e) {
                        diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            format!("exclude pattern '{e}' was removed from documentType"),
                        ));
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
    // DOC202: Markdown-table structured-data rules (ADR 0010). Same
    // fail-closed policy as valueAssertions: removing a rule drops an
    // obligation, and ANY edit to a surviving rule changes what is verified
    // (target document/table/column, key, required column, pattern, enum,
    // required, requireComplete, requireValue, column mapping). Deciding
    // whether an edit is a pure tightening would need regex/glob inclusion
    // reasoning, which is deliberately out of scope: an unprovable change
    // flags and goes to the existing Owner approval flow. Indirect weakening
    // is covered because the referenced markdownTable entry itself also
    // flags on any change. Additions only add checks and stay silent.
    flag_removed_or_changed(
        "markdownTable",
        &trusted.markdown_tables,
        &candidate.markdown_tables,
        |t| &t.id,
        diagnostics,
    );
    flag_removed_or_changed(
        "idTraceability",
        &trusted.id_traceability,
        &candidate.id_traceability,
        |t| &t.id,
        diagnostics,
    );
    flag_removed_or_changed(
        "tableComparison",
        &trusted.table_comparisons,
        &candidate.table_comparisons,
        |t| &t.id,
        diagnostics,
    );
    // DOC202: freshness (ADR 0007). Enabling either check only adds
    // diagnostics (tightening, silent); disabling a previously enabled
    // check weakens and flags. Entry points are reachability roots: ADDING
    // an entry point can only grow the reachable set (fewer DOC303
    // orphans), so addition is the relaxation (-> DOC202). Removing one
    // can only shrink the reachable set (more orphans reported) and stays
    // silent as a tightening. Same-set reorders compare equal and stay
    // silent; a swap (add + remove) flags via its added member.
    // (ADR 0007 §Trusted-contract interplay states the same direction.)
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
            for ep in &c.entry_points {
                if !t.entry_points.contains(ep) {
                    diagnostics.push(mk_relax(
                        "DOC202",
                        "freshness",
                        format!("freshness.orphanDocuments entryPoint '{ep}' was added"),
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

/// Effective banned-placeholder set: `None` (missing/null) enforces the
/// canonical built-in defaults; any explicit list (including `Some([])`
/// = disabled) is used as-is.
fn effective_banned_placeholders(opt: &Option<Vec<String>>) -> Vec<String> {
    match opt {
        None => default_banned_placeholders(),
        Some(list) => list.clone(),
    }
}

/// Flag removed or changed entries of an id-keyed contract array.
///
/// Conservative by construction: exact equality only, so a change that might
/// be a tightening still flags (Owner approval decides). This deliberately
/// avoids any regex/glob inclusion solver. Additions are silent because an
/// extra rule can only add diagnostics. Cross-rule weakening is covered
/// because every rule that changes -- including a referenced table -- flags.
fn flag_removed_or_changed<T: PartialEq>(
    label: &str,
    trusted: &[T],
    candidate: &[T],
    id_of: impl Fn(&T) -> &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for t in trusted {
        match candidate.iter().find(|c| id_of(c) == id_of(t)) {
            None => diagnostics.push(mk_relax(
                "DOC202",
                id_of(t),
                format!("{label} '{}' was removed from the contract", id_of(t)),
            )),
            Some(c) if c != t => diagnostics.push(mk_relax(
                "DOC202",
                id_of(t),
                format!(
                    "{label} '{}' was changed (target or constraint may be weakened)",
                    id_of(t)
                ),
            )),
            Some(_) => {}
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

    fn trace_contract(tables: serde_json::Value, trace: serde_json::Value) -> Contract {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
            "changeRequirements": [],
            "protected": {"paths": []},
            "markdownTables": tables,
            "idTraceability": [trace]
        }))
        .unwrap()
    }

    #[test]
    fn id_traceability_extensions_are_doc202_protected() {
        let tables = json!([
            {"id":"defs","documentType":"guide","heading":"Defs","keyColumn":"ID"},
            {"id":"refs","documentType":"guide","heading":"Refs","keyColumn":"ID"}
        ]);
        let trusted_trace = json!({
            "id": "trace",
            "definitions": {"table":"defs","column":"ID"},
            "references": [{"table":"refs","column":"ID"}],
            "requireComplete": true,
            "referenceParsing": {"mode":"extract","expandRanges":true},
            "prefixScope": {"include":["X"],"exclude":["Y"]}
        });
        let trace = |patch: serde_json::Value| {
            let mut t = trusted_trace.clone();
            for (k, v) in patch.as_object().expect("object") {
                t[k] = v.clone();
            }
            t
        };
        let mut changed_tables = tables.clone();
        changed_tables[1]["heading"] = json!("Other Refs");
        let cases: Vec<(&str, serde_json::Value, serde_json::Value)> = vec![
            (
                "expandRanges disabled",
                trace(json!({"referenceParsing":{"mode":"extract","expandRanges":false}})),
                tables.clone(),
            ),
            (
                "extraction mode changed",
                trace(json!({"referenceParsing":{"mode":"exact","expandRanges":true}})),
                tables.clone(),
            ),
            (
                "referenceParsing removed",
                trace(json!({"referenceParsing": null})),
                tables.clone(),
            ),
            (
                "prefix include changed",
                trace(json!({"prefixScope":{"include":["X2"],"exclude":["Y"]}})),
                tables.clone(),
            ),
            (
                "prefix exclude removed",
                trace(json!({"prefixScope":{"include":["X"]}})),
                tables.clone(),
            ),
            (
                "prefixScope removed",
                trace(json!({"prefixScope": null})),
                tables.clone(),
            ),
            (
                "requireComplete removed",
                trace(json!({"requireComplete": false})),
                tables.clone(),
            ),
            (
                "rule id changed",
                trace(json!({"id":"renamed"})),
                tables.clone(),
            ),
            (
                "reference table changed",
                trace(json!({"references":[{"table":"defs","column":"ID"}]})),
                tables.clone(),
            ),
            (
                "definition column changed",
                trace(json!({"definitions":{"table":"defs","column":"Other"}})),
                tables.clone(),
            ),
            (
                "indirect table change",
                trusted_trace.clone(),
                changed_tables,
            ),
        ];
        for (name, candidate_trace, candidate_tables) in cases {
            let trusted = trace_contract(tables.clone(), trusted_trace.clone());
            let candidate = trace_contract(candidate_tables, candidate_trace);
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
            assert!(
                doc202s(&diags)
                    .iter()
                    .any(|d| !d.actual.as_deref().unwrap_or("").is_empty()),
                "case '{name}' must be DOC202-protected, got: {diags:?}"
            );
        }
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
    fn added_paths_pattern_is_doc202() {
        // First-match-wins: an addition to any surviving type can steal
        // files from a stricter later type, so additions flag (see the
        // classification simulation in
        // `added_paths_pattern_steals_from_later_type`).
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
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("extra/*.md")),
            "added paths pattern must flag, got: {diags:?}"
        );
    }

    /// First-match-wins simulation (mirrors `discovery::classify`: first
    /// type whose `paths` match and whose `exclude` does not match wins).
    /// Proves the C-2 hazard: a pattern added to an EARLIER type steals a
    /// file the trusted contract classified under a stricter LATER type.
    #[test]
    fn added_paths_pattern_steals_from_later_type() {
        fn classify(names_paths: &[(&str, &[&str])], rel: &str) -> Option<String> {
            for (name, paths) in names_paths {
                let hit = paths.iter().any(|p| {
                    glob::Pattern::new(p).is_ok_and(|pat| {
                        pat.matches_with(
                            rel,
                            glob::MatchOptions {
                                case_sensitive: true,
                                require_literal_separator: true,
                                require_literal_leading_dot: false,
                            },
                        )
                    })
                });
                if hit {
                    return Some((*name).to_string());
                }
            }
            None
        }
        let trusted: Vec<(&str, &[&str])> =
            vec![("loose", &["docs/loose/*.md"]), ("strict", &["docs/*.md"])];
        let candidate: Vec<(&str, &[&str])> = vec![
            ("loose", &["docs/loose/*.md", "docs/*.md"]),
            ("strict", &["docs/*.md"]),
        ];
        assert_eq!(
            classify(&trusted, "docs/important.md").as_deref(),
            Some("strict")
        );
        assert_eq!(
            classify(&candidate, "docs/important.md").as_deref(),
            Some("loose"),
            "added earlier-type pattern must steal the file in simulation"
        );
        // And the evasion check flags that exact addition as DOC202.
        let mk = |loose_paths: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [
                    {"name": "loose", "paths": loose_paths},
                    {"name": "strict", "paths": ["docs/*.md"]}
                ],
                "changeRequirements": [],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        let (t, c) = (
            mk(json!(["docs/loose/*.md"])),
            mk(json!(["docs/loose/*.md", "docs/*.md"])),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("docs/*.md")),
            "stealing paths addition must be DOC202, got: {diags:?}"
        );
    }

    #[test]
    fn removed_exclude_is_doc202_r10_rerouting() {
        // R10: removing an exclusion is silent today. It must flag as
        // DOC202: under first-match-wins, dropping an EARLIER type's
        // exclusion re-routes files that the trusted contract classified
        // under a stricter LATER type into the earlier (laxer) type.
        // Fixture: trusted classifies `docs/strict-x.md` as `strict`
        // (early type excludes it); candidate drops the exclusion so the
        // lax early type wins first-match.
        fn classify(names_paths_excl: &[(&str, &[&str], &[&str])], rel: &str) -> Option<String> {
            for (name, paths, excl) in names_paths_excl {
                let hit = paths.iter().any(|p| {
                    glob::Pattern::new(p).is_ok_and(|pat| {
                        pat.matches_with(
                            rel,
                            glob::MatchOptions {
                                case_sensitive: true,
                                require_literal_separator: true,
                                require_literal_leading_dot: false,
                            },
                        )
                    })
                });
                let excluded = excl.iter().any(|p| {
                    glob::Pattern::new(p).is_ok_and(|pat| {
                        pat.matches_with(
                            rel,
                            glob::MatchOptions {
                                case_sensitive: true,
                                require_literal_separator: true,
                                require_literal_leading_dot: false,
                            },
                        )
                    })
                });
                if hit && !excluded {
                    return Some((*name).to_string());
                }
            }
            None
        }
        let trusted_cfg: Vec<(&str, &[&str], &[&str])> = vec![
            ("early", &["docs/*.md"], &["docs/strict-*.md"]),
            ("strict", &["docs/strict-*.md"], &[]),
        ];
        let candidate_cfg: Vec<(&str, &[&str], &[&str])> = vec![
            ("early", &["docs/*.md"], &[]),
            ("strict", &["docs/strict-*.md"], &[]),
        ];
        assert_eq!(
            classify(&trusted_cfg, "docs/strict-x.md").as_deref(),
            Some("strict")
        );
        assert_eq!(
            classify(&candidate_cfg, "docs/strict-x.md").as_deref(),
            Some("early"),
            "dropping the early exclusion must re-route the file in simulation"
        );
        // And the evasion check must flag that exact removal as DOC202.
        let mk = |early_exclude: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [
                    {"name": "early", "paths": ["docs/*.md"], "exclude": early_exclude},
                    {"name": "strict", "paths": ["docs/strict-*.md"],
                     "requiredSections": ["Context"]}
                ],
                "changeRequirements": [],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        let (t, c) = (mk(json!(["docs/strict-*.md"])), mk(json!([])));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("docs/strict-*.md")),
            "removed exclusion must be DOC202, got: {diags:?}"
        );
    }

    #[test]
    fn exclude_pure_reorder_stays_silent() {
        // Set-identical excludes in a different order compare equal
        // (normalize: sort-compare via set membership): silent.
        let mk = |excl: serde_json::Value| {
            serde_json::from_value::<Contract>(json!({
                "schemaVersion": 1,
                "documentTypes": [
                    {"name": "early", "paths": ["docs/*.md"], "exclude": excl}
                ],
                "changeRequirements": [],
                "protected": {"paths": []}
            }))
            .unwrap()
        };
        let (t, c) = (
            mk(json!(["docs/a-*.md", "docs/b-*.md"])),
            mk(json!(["docs/b-*.md", "docs/a-*.md"])),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "pure exclude reorder must stay silent, got: {diags:?}"
        );
    }

    #[test]
    fn removed_exclude_is_doc202_not_silent() {
        // R10: removing an exclusion widens the earlier type's match set,
        // which can re-route files under first-match-wins (see
        // `removed_exclude_is_doc202_r10_rerouting`), so every removal
        // flags as DOC202 (fail-closed; Owner approval clears it).
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["exclude"] = json!(["docs/adr/draft-*.md"]);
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
                .contains("docs/adr/draft-*.md")),
            "exclude removal must be DOC202, got: {diags:?}"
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
    fn entry_point_addition_is_doc202_removal_is_silent() {
        // Entry points are reachability roots: ADDING one grows the
        // reachable set (fewer DOC303 orphans) and is the relaxation.
        // Removing one shrinks it (more orphans reported) and tightens.
        let diff = |from: serde_json::Value, to: serde_json::Value| {
            let (t, c) = (
                full_contract(|_| {}, json!([]), from),
                full_contract(|_| {}, json!([]), to),
            );
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
            diags
        };
        // 1. Addition flags.
        let diags = diff(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }}),
        );
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("AGENTS.md")),
            "added entryPoint must flag, got: {diags:?}"
        );
        // 2. Removal stays silent.
        let diags = diff(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
        );
        assert!(
            diags.is_empty(),
            "removed entryPoint only tightens, must stay silent, got: {diags:?}"
        );
        // 3. Same-set reorder stays silent.
        let diags = diff(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["AGENTS.md", "README.md"] }}),
        );
        assert!(
            diags.is_empty(),
            "reordered entryPoints compare equal, must stay silent, got: {diags:?}"
        );
        // 4. Swap (add + remove) flags via its added member.
        let diags = diff(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["AGENTS.md"] }}),
        );
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("AGENTS.md")),
            "swapped entryPoints must flag the addition, got: {diags:?}"
        );
        // 5. Disabling the orphan check flags.
        let diags = diff(
            json!({"orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }}),
            json!({"orphanDocuments": { "enabled": false, "entryPoints": ["README.md"] }}),
        );
        assert!(
            doc202s(&diags).iter().any(|d| d
                .actual
                .as_deref()
                .unwrap_or("")
                .contains("orphanDocuments was disabled")),
            "orphan disable must flag, got: {diags:?}"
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

    #[test]
    fn defaults_subset_placeholders_is_doc202() {
        // Trusted `None` enforces the canonical defaults: a candidate
        // explicit subset silently dropping tokens is the C-1 hole.
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["TODO"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("FIXME")),
            "subset of defaults must flag removed tokens, got: {diags:?}"
        );
    }

    #[test]
    fn effective_placeholder_sets_compare_by_value_not_spelling() {
        // Equal effective sets stay silent: reordered, explicit full
        // defaults, and ASCII-case variants of the defaults.
        let full =
            serde_json::to_value(documentation_contract::default_banned_placeholders()).unwrap();
        let mut reordered = documentation_contract::default_banned_placeholders();
        reordered.reverse();
        let reordered = serde_json::to_value(&reordered).unwrap();
        let mut lowered = documentation_contract::default_banned_placeholders();
        for s in &mut lowered {
            *s = s.to_ascii_lowercase();
        }
        let lowered = serde_json::to_value(&lowered).unwrap();
        for (label, candidate_list) in [
            ("reordered", reordered),
            ("explicit-full", full),
            ("ascii-lower", lowered),
        ] {
            let (t, c) = contracts(
                adr_type("adr", |_| {}),
                adr_type("adr", |dt| {
                    dt["bannedPlaceholders"] = candidate_list.clone();
                }),
            );
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
            assert!(
                diags.is_empty(),
                "{label} defaults must compare equal to None, got: {diags:?}"
            );
        }
        // Additions tighten and stay silent.
        let (t, c) = contracts(
            adr_type("adr", |_| {}),
            adr_type("adr", |dt| {
                let mut plus = documentation_contract::default_banned_placeholders();
                plus.push("WIP".to_string());
                dt["bannedPlaceholders"] = serde_json::to_value(&plus).unwrap();
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "superset of defaults is a tightening, must stay silent, got: {diags:?}"
        );
        // Explicit subset restored to defaults (Some(subset) -> None)
        // tightens and stays silent: no "reset to defaults" flag.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["TODO"]);
            }),
            adr_type("adr", |_| {}),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "subset -> defaults widens enforcement, must stay silent, got: {diags:?}"
        );
    }

    #[test]
    fn explicit_empty_placeholders_always_flags_when_trusted_nonempty() {
        // Some(list) -> Some([]) drops every token: DOC202.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["TODO", "FIXME"]);
            }),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!([]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            !doc202s(&diags).is_empty(),
            "explicit disable from a non-empty policy must flag, got: {diags:?}"
        );
    }

    #[test]
    fn placeholder_exact_match_tokens_flag_on_case_only_swap() {
        // R12 semantic matrix: the engine (`contains_placeholder` in
        // rules.rs) folds case ONLY for all-ASCII-alpha tokens; every
        // other token matches exactly (`body.contains`). The evasion
        // comparison must key identically, so case-only swaps of
        // exact-match tokens flag while ASCII-alpha swaps stay silent.
        // Symbol-bearing token: TODO: vs todo: differ in enforcement.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["TODO:"]);
            }),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["todo:"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("TODO:")),
            "case-only swap of exact-match token TODO: must flag, got: {diags:?}"
        );
        // Digit-bearing token: FIXME1 vs fixme1 differ in enforcement.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["FIXME1"]);
            }),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["fixme1"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            doc202s(&diags)
                .iter()
                .any(|d| d.actual.as_deref().unwrap_or("").contains("FIXME1")),
            "case-only swap of exact-match token FIXME1 must flag, got: {diags:?}"
        );
        // ASCII-alpha-only token: TODO vs todo enforce identically: silent.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["TODO"]);
            }),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["todo"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "case-only swap of ASCII-alpha token TODO must stay silent, got: {diags:?}"
        );
        // Non-ASCII tokens match exactly: identical stays silent, and
        // distinct tokens flag like any other removal.
        let (t, c) = contracts(
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["\u{672a}\u{8a18}\u{5165}"]);
            }),
            adr_type("adr", |dt| {
                dt["bannedPlaceholders"] = json!(["\u{672a}\u{8a18}\u{5165}"]);
            }),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &t, &c, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "identical non-ASCII token must stay silent, got: {diags:?}"
        );
    }

    // ---- ADR 0010: Markdown-table structured-data rules (DOC-R1) ----

    fn table_contract(
        tables: serde_json::Value,
        traces: serde_json::Value,
        comparisons: serde_json::Value,
    ) -> Contract {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [
                { "name": "req", "paths": ["docs/req.md"] },
                { "name": "acc", "paths": ["docs/acc.md"] }
            ],
            "markdownTables": tables,
            "idTraceability": traces,
            "tableComparisons": comparisons
        }))
        .expect("table contract")
    }

    fn base_table() -> serde_json::Value {
        json!({
            "id": "reqs", "documentType": "req", "heading": "Requirements",
            "keyColumn": "ID", "requiredColumns": ["ID", "Status"],
            "columns": {
                "ID": { "pattern": "^FR-[0-9]{3}$" },
                "Status": { "enum": ["IMPLEMENTED", "NOT_IMPLEMENTED"], "required": true }
            }
        })
    }

    fn base_trace() -> serde_json::Value {
        json!({
            "id": "trace",
            "definitions": { "table": "reqs", "column": "ID" },
            "references": [{ "table": "acc", "column": "Requirement ID" }],
            "requireComplete": true
        })
    }

    fn base_comparison() -> serde_json::Value {
        json!({
            "id": "status",
            "canonical": { "table": "reqs", "keyColumn": "ID" },
            "transcription": { "table": "acc", "keyColumn": "Requirement ID" },
            "columns": { "Status": "Status" },
            "requireValue": true
        })
    }

    /// Every edit that can weaken a Markdown-table rule must be DOC202. The
    /// policy is deliberately conservative: an edit that might be a
    /// tightening still flags and goes to the existing Owner approval flow,
    /// because deciding regex/glob inclusion is out of scope.
    #[test]
    fn markdown_table_rule_weakening_variants_are_doc202() {
        let mut variants: Vec<(
            &str,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
        )> = Vec::new();
        // Lane A: markdownTables.
        variants.push(("markdownTables removed", json!([]), json!([]), json!([])));
        variants.push((
            "table removed",
            json!([]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["id"] = json!("renamed");
        variants.push((
            "table id renamed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["documentType"] = json!("acc");
        variants.push((
            "table documentType changed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["heading"] = json!("Other heading");
        variants.push((
            "table heading changed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v.as_object_mut().unwrap().remove("keyColumn");
        variants.push((
            "keyColumn removed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["requiredColumns"] = json!(["ID"]);
        variants.push((
            "required column removed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["columns"].as_object_mut().unwrap().remove("Status");
        variants.push((
            "column constraint removed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["columns"]["Status"]["required"] = json!(false);
        variants.push((
            "required relaxed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["columns"]["ID"]
            .as_object_mut()
            .unwrap()
            .remove("pattern");
        variants.push((
            "pattern removed",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        let mut v = base_table();
        v["columns"]["Status"]["enum"] = json!(["IMPLEMENTED", "NOT_IMPLEMENTED", "DONE"]);
        variants.push((
            "enum widened",
            json!([v]),
            json!([base_trace()]),
            json!([base_comparison()]),
        ));
        // Lane B: idTraceability.
        variants.push((
            "idTraceability removed",
            json!([base_table()]),
            json!([]),
            json!([base_comparison()]),
        ));
        variants.push((
            "trace removed",
            json!([base_table()]),
            json!([]),
            json!([base_comparison()]),
        ));
        let mut v = base_trace();
        v["id"] = json!("renamed");
        variants.push((
            "trace id renamed",
            json!([base_table()]),
            json!([v]),
            json!([base_comparison()]),
        ));
        let mut v = base_trace();
        v["definitions"]["column"] = json!("Status");
        variants.push((
            "definition column changed",
            json!([base_table()]),
            json!([v]),
            json!([base_comparison()]),
        ));
        let mut v = base_trace();
        v["references"] = json!([]);
        variants.push((
            "reference removed",
            json!([base_table()]),
            json!([v]),
            json!([base_comparison()]),
        ));
        let mut v = base_trace();
        v["references"][0]["column"] = json!("Status");
        variants.push((
            "reference column swapped",
            json!([base_table()]),
            json!([v]),
            json!([base_comparison()]),
        ));
        let mut v = base_trace();
        v["requireComplete"] = json!(false);
        variants.push((
            "requireComplete relaxed",
            json!([base_table()]),
            json!([v]),
            json!([base_comparison()]),
        ));
        // Lane C: tableComparisons.
        variants.push((
            "tableComparisons removed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([]),
        ));
        variants.push((
            "comparison removed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([]),
        ));
        let mut v = base_comparison();
        v["id"] = json!("renamed");
        variants.push((
            "comparison id renamed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["canonical"]["table"] = json!("acc");
        variants.push((
            "canonical table changed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["transcription"]["table"] = json!("reqs");
        variants.push((
            "transcription table changed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["transcription"]
            .as_object_mut()
            .unwrap()
            .remove("keyColumn");
        variants.push((
            "comparison keyColumn removed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["columns"] = json!({});
        variants.push((
            "column mapping removed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["columns"]["Status"] = json!("ID");
        variants.push((
            "column mapping swapped",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));
        let mut v = base_comparison();
        v["requireValue"] = json!(false);
        variants.push((
            "requireValue relaxed",
            json!([base_table()]),
            json!([base_trace()]),
            json!([v]),
        ));

        for (label, tables, traces, comparisons) in variants {
            let trusted = table_contract(
                json!([base_table()]),
                json!([base_trace()]),
                json!([base_comparison()]),
            );
            let candidate = table_contract(tables, traces, comparisons);
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
            assert!(
                !doc202s(&diags).is_empty(),
                "{label}: weakening must be DOC202, got {diags:?}"
            );
        }
    }

    #[test]
    fn markdown_table_identical_additive_and_initial_contracts_are_silent() {
        let base = || {
            table_contract(
                json!([base_table()]),
                json!([base_trace()]),
                json!([base_comparison()]),
            )
        };
        // Identical rules: no diagnostic.
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &base(), &base(), &[], &mut diags);
        assert!(diags.is_empty(), "identical must be silent, got {diags:?}");

        // Initial introduction: the trusted contract has no such rules.
        let empty = table_contract(json!([]), json!([]), json!([]));
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &empty, &base(), &[], &mut diags);
        assert!(
            diags.is_empty(),
            "initial introduction only adds checks, must be silent, got {diags:?}"
        );

        // Adding one more rule tightens, so it stays silent.
        let mut extra = base_table();
        extra["id"] = json!("extra");
        let added = table_contract(
            json!([base_table(), extra]),
            json!([base_trace()]),
            json!([base_comparison()]),
        );
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &base(), &added, &[], &mut diags);
        assert!(
            diags.is_empty(),
            "adding a rule only tightens, must be silent, got {diags:?}"
        );
    }

    #[test]
    fn markdown_table_definition_sources_and_document_paths_are_protected() {
        let table = |document: Option<&str>| {
            let mut t = json!({
                "id": "reqs", "documentType": "req", "heading": "Requirements", "keyColumn": "ID"
            });
            if let Some(d) = document {
                t["document"] = json!(d);
            }
            t
        };
        let trace = |defs: serde_json::Value, require_complete: bool| {
            json!({
                "id": "trace", "definitions": defs,
                "references": [{ "table": "reqs", "column": "ID" }],
                "requireComplete": require_complete
            })
        };
        let trusted = table_contract(
            json!([table(Some("docs/req.md"))]),
            json!([trace(
                json!([{ "table": "reqs", "column": "ID" }, { "table": "reqs", "column": "Status" }]),
                true
            )]),
            json!([]),
        );
        let candidates = vec![
            (
                "definition source removed",
                table_contract(
                    json!([table(Some("docs/req.md"))]),
                    json!([trace(json!([{ "table": "reqs", "column": "ID" }]), true)]),
                    json!([]),
                ),
            ),
            (
                "document path removed",
                table_contract(
                    json!([table(None)]),
                    json!([trace(
                        json!([{ "table": "reqs", "column": "ID" }, { "table": "reqs", "column": "Status" }]),
                        true
                    )]),
                    json!([]),
                ),
            ),
            (
                "document path changed",
                table_contract(
                    json!([table(Some("docs/other.md"))]),
                    json!([trace(
                        json!([{ "table": "reqs", "column": "ID" }, { "table": "reqs", "column": "Status" }]),
                        true
                    )]),
                    json!([]),
                ),
            ),
            (
                "requireComplete removed",
                table_contract(
                    json!([table(Some("docs/req.md"))]),
                    json!([trace(
                        json!([{ "table": "reqs", "column": "ID" }, { "table": "reqs", "column": "Status" }]),
                        false
                    )]),
                    json!([]),
                ),
            ),
        ];
        for (label, candidate) in candidates {
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
            assert!(
                !doc202s(&diags).is_empty(),
                "{label}: extension change must be DOC202, got {diags:?}"
            );
        }
        // Identical extended contract stays silent.
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &trusted, &trusted, &[], &mut diags);
        assert!(diags.is_empty(), "identical must be silent, got {diags:?}");
    }

    #[test]
    fn state_rank_compare_and_date_columns_are_doc202_protected() {
        let table = |rank: serde_json::Value, planned: serde_json::Value| {
            json!({
                "id": "reqs", "documentType": "req", "heading": "Requirements",
                "keyColumn": "ID",
                "plannedColumn": planned,
                "actualColumn": planned,
                "columns": { "Status": { "stateRank": rank } }
            })
        };
        let comparison = |mode: &str| {
            json!([{
                "id": "status",
                "canonical": { "table": "reqs" },
                "transcription": { "table": "reqs" },
                "columns": { "Status": "Status" },
                "compare": { "Status": mode }
            }])
        };
        let trusted = table_contract(
            json!([table(json!(["A", "B"]), json!("Planned"))]),
            json!([]),
            comparison("at-least"),
        );
        let candidates = vec![
            (
                "stateRank removed",
                table_contract(
                    json!([table(json!(null), json!("Planned"))]),
                    json!([]),
                    comparison("at-least"),
                ),
            ),
            (
                "stateRank reordered",
                table_contract(
                    json!([table(json!(["B", "A"]), json!("Planned"))]),
                    json!([]),
                    comparison("at-least"),
                ),
            ),
            (
                "compare weakened to exact",
                table_contract(
                    json!([table(json!(["A", "B"]), json!("Planned"))]),
                    json!([]),
                    comparison("exact"),
                ),
            ),
            (
                "planned column changed",
                table_contract(
                    json!([table(json!(["A", "B"]), json!("Other"))]),
                    json!([]),
                    comparison("at-least"),
                ),
            ),
        ];
        for (label, candidate) in candidates {
            let mut diags = Vec::new();
            check_against_trusted(Path::new("."), &trusted, &candidate, &[], &mut diags);
            assert!(
                !doc202s(&diags).is_empty(),
                "{label}: must be DOC202, got {diags:?}"
            );
        }
        let mut diags = Vec::new();
        check_against_trusted(Path::new("."), &trusted, &trusted, &[], &mut diags);
        assert!(diags.is_empty(), "identical must be silent, got {diags:?}");
    }
}
