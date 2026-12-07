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
                if let Some(t) = &tdt.allowed_statuses {
                    match &cdt.allowed_statuses {
                        None => diagnostics.push(mk_relax(
                            "DOC202",
                            &tdt.name,
                            "allowedStatuses was removed (status check disabled)".to_string(),
                        )),
                        Some(c) => {
                            for s in t {
                                if !c.contains(s) {
                                    // Narrowing is fine; widening is flagged below.
                                }
                            }
                            if c.len() > t.len() {
                                diagnostics.push(mk_relax(
                                    "DOC202",
                                    &tdt.name,
                                    format!(
                                        "allowedStatuses widened: {} -> {}",
                                        t.join(","),
                                        c.join(",")
                                    ),
                                ));
                            }
                        }
                    }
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
            }
        }
    }
    // DOC202: removed changeRequirement ids (obligation dropped).
    for req in &trusted.change_requirements {
        if !candidate.change_requirements.iter().any(|c| c.id == req.id) {
            diagnostics.push(mk_relax(
                "DOC202",
                &req.id,
                format!(
                    "changeRequirement '{}' was removed from the contract",
                    req.id
                ),
            ));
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
    // DOC205-adjacent: exception list growth.
    if candidate.exceptions.len() > trusted.exceptions.len() {
        diagnostics.push(Diagnostic {
            id: "DOC205".to_string(),
            severity: Severity::Error,
            message: format!(
                "exception list grew from {} to {} entries",
                trusted.exceptions.len(),
                candidate.exceptions.len()
            ),
            document_type: None,
            path: "documentation.contract.json".to_string(),
            line: None,
            column: None,
            contract_ref: Some("exceptions".to_string()),
            expected: Some("no unapproved exception growth".to_string()),
            actual: Some(format!(
                "+{}",
                candidate.exceptions.len() - trusted.exceptions.len()
            )),
            remediation: Some("Remove the added exceptions or obtain Owner approval.".to_string()),
        });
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
                severity: Severity::Warning,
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
}
