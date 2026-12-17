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
        if let Some(max) = cfg.max_bytes_per_document {
            // Per classified document: read the on-disk size via
            // symlink_metadata (never follow symlinks, mirroring
            // discovery). Symlinks are skipped, not measured.
            if let Ok(meta) = std::fs::symlink_metadata(&doc.path) {
                if meta.file_type().is_symlink() {
                    continue;
                }
                let size = meta.len();
                if size > max {
                    diagnostics.push(Diagnostic {
                        id: "DOC401".to_string(),
                        severity: Severity::Error,
                        message: format!("document '{}' is {size} bytes (limit {max})", doc.rel),
                        document_type: Some(dt.clone()),
                        path: doc.rel.clone(),
                        line: None,
                        column: None,
                        contract_ref: Some("overDocumentation.maxBytesPerDocument".to_string()),
                        expected: Some(format!("<= {max} bytes")),
                        actual: Some(format!("{size} bytes")),
                        remediation: Some("Split or trim the document.".to_string()),
                    });
                }
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;

    fn over_contract(max_bytes: Option<u64>) -> Contract {
        Contract {
            schema_version: 1,
            document_types: Vec::new(),
            change_requirements: Vec::new(),
            protected: documentation_contract::ProtectedConfig::default(),
            exceptions: Vec::new(),
            over_documentation: Some(documentation_contract::OverDocumentationConfig {
                max_bytes_per_document: max_bytes,
                max_sections_per_document: None,
                max_added_documents: None,
                allowed_document_types: None,
            }),
            value_assertions: Vec::new(),
            freshness: None,
            markdown_tables: Vec::new(),
            id_traceability: Vec::new(),
            table_comparisons: Vec::new(),
        }
    }

    fn sized_doc(path: &std::path::Path, rel: &str, classified: bool) -> AnalyzedDocument {
        AnalyzedDocument {
            path: path.to_path_buf(),
            rel: rel.to_string(),
            document_type: if classified {
                Some("spec".to_string())
            } else {
                None
            },
            parsed: parse_markdown("# Title\n"),
        }
    }

    fn bytes_diags(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags
            .iter()
            .filter(|d| {
                d.id == "DOC401"
                    && d.contract_ref.as_deref() == Some("overDocumentation.maxBytesPerDocument")
            })
            .collect()
    }

    #[test]
    fn over_budget_file_emits_doc401_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("big.md");
        std::fs::write(&file, vec![b'x'; 64]).expect("write file");
        let doc = sized_doc(&file, "docs/big.md", true);
        let mut diags = Vec::new();
        check_over_documentation(&over_contract(Some(16)), &[doc], &mut diags);
        let found = bytes_diags(&diags);
        assert_eq!(found.len(), 1, "expected DOC401: {diags:#?}");
        assert_eq!(found[0].severity, Severity::Error);
    }

    #[test]
    fn within_budget_file_passes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("small.md");
        std::fs::write(&file, vec![b'x'; 8]).expect("write file");
        let doc = sized_doc(&file, "docs/small.md", true);
        let mut diags = Vec::new();
        check_over_documentation(&over_contract(Some(1024)), &[doc], &mut diags);
        assert!(
            bytes_diags(&diags).is_empty(),
            "unexpected diagnostics: {diags:#?}"
        );
    }

    #[test]
    fn unclassified_documents_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("big.md");
        std::fs::write(&file, vec![b'x'; 64]).expect("write file");
        let doc = sized_doc(&file, "docs/big.md", false);
        let mut diags = Vec::new();
        check_over_documentation(&over_contract(Some(16)), &[doc], &mut diags);
        assert!(
            bytes_diags(&diags).is_empty(),
            "unclassified docs are out of scope: {diags:#?}"
        );
    }

    #[test]
    fn no_budget_configured_means_no_check() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("big.md");
        std::fs::write(&file, vec![b'x'; 4096]).expect("write file");
        let doc = sized_doc(&file, "docs/big.md", true);
        let mut diags = Vec::new();
        check_over_documentation(&over_contract(None), &[doc], &mut diags);
        assert!(
            bytes_diags(&diags).is_empty(),
            "unexpected diagnostics: {diags:#?}"
        );
    }
}
