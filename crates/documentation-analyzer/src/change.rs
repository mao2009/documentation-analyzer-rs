//! Change-triggered creation/update obligations (DOC101/DOC102).

use documentation_contract::Contract;
use glob::Pattern;

use crate::git::{ChangeStatus, FileChange};
use crate::{Diagnostic, Severity};

fn matches(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| {
        Pattern::new(p)
            .map(|pat| {
                pat.matches_with(
                    path,
                    glob::MatchOptions {
                        case_sensitive: true,
                        require_literal_separator: true,
                        require_literal_leading_dot: false,
                    },
                )
            })
            .unwrap_or(false)
    })
}

pub fn check_change_requirements(
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for req in &contract.change_requirements {
        let triggered: Vec<&FileChange> = changes
            .iter()
            .filter(|c| c.status != ChangeStatus::Deleted && matches(&req.when.paths, &c.path))
            .collect();
        if triggered.is_empty() {
            continue;
        }
        // What would satisfy this requirement?
        let satisfied = if let Some(dt) = &req.require.document_type {
            changes.iter().any(|c| {
                matches_doc_type(contract, dt, &c.path)
                    && change_kind_ok(&req.require.change, c.status)
            })
        } else {
            changes.iter().any(|c| {
                matches(&req.require.paths, &c.path)
                    && change_kind_ok(&req.require.change, c.status)
            })
        };
        if satisfied {
            // Trivial-change evasion: warn when the satisfying doc change is
            // blank/whitespace-only relative to base? Full text comparison
            // needs base content; P0 flags zero-byte added docs via discovery.
            continue;
        }
        let kinds: Vec<String> = triggered
            .iter()
            .map(|c| format!("{} ({})", c.path, c.status.as_str()))
            .collect();
        if req.require.document_type.is_some() {
            diagnostics.push(Diagnostic {
                id: "DOC101".to_string(),
                severity: Severity::Error,
                message: format!(
                    "change '{}' requires a '{}' document to be added or modified (triggered by: {})",
                    req.id,
                    req.require.document_type.as_deref().unwrap_or("?"),
                    kinds.join(", ")
                ),
                document_type: req.require.document_type.clone(),
                path: triggered[0].path.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("changeRequirements[{}]", req.id)),
                expected: Some(format!(
                    "{} document {}",
                    req.require.document_type.as_deref().unwrap_or("?"),
                    req.require.change
                )),
                actual: Some("no matching document change".to_string()),
                remediation: Some("Add or update the required document in the same change.".to_string()),
            });
        } else {
            diagnostics.push(Diagnostic {
                id: "DOC102".to_string(),
                severity: Severity::Error,
                message: format!(
                    "change '{}' requires documentation update under {:?} (triggered by: {})",
                    req.id,
                    req.require.paths,
                    kinds.join(", ")
                ),
                document_type: None,
                path: triggered[0].path.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("changeRequirements[{}]", req.id)),
                expected: Some(format!(
                    "paths {:?} {}",
                    req.require.paths, req.require.change
                )),
                actual: Some("no matching documentation change".to_string()),
                remediation: Some(
                    "Update the required documentation in the same change.".to_string(),
                ),
            });
        }
    }
}

fn matches_doc_type(contract: &Contract, doc_type: &str, path: &str) -> bool {
    contract
        .document_type(doc_type)
        .is_some_and(|dt| matches(&dt.paths, path))
}

fn change_kind_ok(required: &str, status: ChangeStatus) -> bool {
    match required {
        "added" => status == ChangeStatus::Added,
        "modified" => status == ChangeStatus::Modified || status == ChangeStatus::Renamed,
        "added-or-modified" => {
            status == ChangeStatus::Added
                || status == ChangeStatus::Modified
                || status == ChangeStatus::Renamed
        }
        _ => false,
    }
}
