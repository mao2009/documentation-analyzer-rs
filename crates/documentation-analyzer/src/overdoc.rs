//! Over-documentation suppression (DOC401).

use documentation_contract::Contract;

use crate::git::FileChange;
use crate::{AnalyzedDocument, Diagnostic, Severity};

pub fn check_over_documentation(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(cfg) = &contract.over_documentation else {
        return;
    };
    for doc in documents {
        let Some(dt) = &doc.document_type else {
            continue;
        };
        if let Some(allowed) = &cfg.allowed_document_types {
            if !allowed.iter().any(|a| a == dt) {
                diagnostics.push(Diagnostic {
                    id: "DOC401".to_string(),
                    severity: Severity::Error,
                    message: format!("document type '{dt}' is not allowed ({})", doc.rel),
                    document_type: Some(dt.clone()),
                    path: doc.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: Some("overDocumentation.allowedDocumentTypes".to_string()),
                    expected: Some(allowed.join(", ")),
                    actual: Some(dt.clone()),
                    remediation: Some("Remove the document or allow its type.".to_string()),
                });
            }
        }
        if let Some(max) = cfg.max_sections_per_document {
            if doc.parsed.sections.len() > max {
                diagnostics.push(Diagnostic {
                    id: "DOC401".to_string(),
                    severity: Severity::Warning,
                    message: format!(
                        "document '{}' has {} sections (limit {max})",
                        doc.rel,
                        doc.parsed.sections.len()
                    ),
                    document_type: Some(dt.clone()),
                    path: doc.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: Some("overDocumentation.maxSectionsPerDocument".to_string()),
                    expected: Some(format!("<= {max} sections")),
                    actual: Some(format!("{} sections", doc.parsed.sections.len())),
                    remediation: Some("Split or trim the document.".to_string()),
                });
            }
        }
    }
    let _ = cfg.max_bytes_per_document;
}

/// Budget on newly added documents in a diff (whitespace-only additions do
/// not count: the caller only passes name-status, so P0 counts files; content
/// blankness is checked during worktree analysis as DOC003/DOC011).
pub fn check_added_budget(
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(cfg) = &contract.over_documentation else {
        return;
    };
    let Some(max) = cfg.max_added_documents else {
        return;
    };
    let added = changes
        .iter()
        .filter(|c| c.status == crate::git::ChangeStatus::Added && c.path.ends_with(".md"))
        .count();
    if added > max {
        diagnostics.push(Diagnostic {
            id: "DOC401".to_string(),
            severity: Severity::Error,
            message: format!("change adds {added} documents (limit {max})"),
            document_type: None,
            path: ".".to_string(),
            line: None,
            column: None,
            contract_ref: Some("overDocumentation.maxAddedDocuments".to_string()),
            expected: Some(format!("<= {max} added documents")),
            actual: Some(format!("{added} added")),
            remediation: Some("Add only the documents this change needs.".to_string()),
        });
    }
}
