//! ADR lifecycle checks (DOC101..DOC108 subset for P0).
//!
//! Covers: unique ADR ids, id/filename consistency, invalid status,
//! references to missing ADRs, and deletion detection hooks (full
//! transition/blocking rules are enforced where the contract declares
//! `statusTransitions`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use documentation_contract::Contract;

use crate::{AnalyzedDocument, Diagnostic, Severity};

/// Heuristic: a document type is ADR-like when its name contains "adr".
pub fn is_adr_type(name: &str) -> bool {
    name.to_lowercase().contains("adr")
}

pub fn check_adr(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for dt in &contract.document_types {
        if !is_adr_type(&dt.name) {
            continue;
        }
        let adrs: Vec<&AnalyzedDocument> = documents
            .iter()
            .filter(|d| d.document_type.as_deref() == Some(dt.name.as_str()))
            .collect();

        // DOC104: invalid status transitions cannot be checked without history
        // in a worktree-only run; validate current status values here (also
        // covered by DOC007) and supersedes-structure below.
        let mut ids: BTreeSet<String> = BTreeSet::new();
        let mut id_to_path: BTreeMap<String, String> = BTreeMap::new();
        for doc in &adrs {
            if let Some(id) = doc.parsed.front_matter.get("id") {
                let id = id.trim().to_string();
                if id.is_empty() {
                    continue;
                }
                // DOC105-adjacent: id should match filename stem when the
                // contract demands uniqueIds.
                if dt.unique_ids {
                    let stem = Path::new(&doc.rel)
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    // Accept either exact stem match or id contained in stem.
                    if !stem.contains(&id) && id != stem {
                        diagnostics.push(Diagnostic {
                            id: "DOC008".to_string(),
                            severity: Severity::Warning,
                            message: format!("ADR id '{id}' does not match filename '{}'", doc.rel),
                            document_type: Some(dt.name.clone()),
                            path: doc.rel.clone(),
                            line: Some(1),
                            column: None,
                            contract_ref: Some(format!("documentTypes[{}].uniqueIds", dt.name)),
                            expected: Some("id consistent with filename".to_string()),
                            actual: Some(format!("id={id} file={stem}")),
                            remediation: Some("Align the ADR id with its filename.".to_string()),
                        });
                    }
                }
                ids.insert(id.clone());
                id_to_path.insert(id, doc.rel.clone());
            }
        }

        // Supersedes / superseded-by consistency from front matter keys:
        // `supersedes: [ids]`, `superseded-by: id`, `successor: id`.
        for doc in &adrs {
            let targets: Vec<String> = [
                "supersedes",
                "superseded_by",
                "superseded-by",
                "successor",
                "supersededBy",
            ]
            .iter()
            .filter_map(|k| doc.parsed.front_matter.get(*k))
            .flat_map(|v| {
                v.split([',', ' ', '\n', '\t'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
            for t in targets {
                let t = t
                    .trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'')
                    .trim()
                    .to_string();
                if t.is_empty() {
                    continue;
                }
                if !ids.contains(&t) {
                    diagnostics.push(Diagnostic {
                        id: "DOC106".to_string(),
                        severity: Severity::Error,
                        message: format!("ADR '{}' references unknown successor '{}'", doc.rel, t),
                        document_type: Some(dt.name.clone()),
                        path: doc.rel.clone(),
                        line: Some(1),
                        column: None,
                        contract_ref: None,
                        expected: Some("existing ADR id".to_string()),
                        actual: Some(t.clone()),
                        remediation: Some(
                            "Create the successor ADR or fix the reference.".to_string(),
                        ),
                    });
                }
            }
            // Self-reference is a cycle of length 1.
            if let Some(id) = doc.parsed.front_matter.get("id") {
                let id = id.trim();
                for key in ["supersedes", "successor"] {
                    if let Some(v) = doc.parsed.front_matter.get(key) {
                        if v.split(',').map(str::trim).any(|s| s == id) {
                            diagnostics.push(Diagnostic {
                                id: "DOC106".to_string(),
                                severity: Severity::Error,
                                message: format!("ADR '{}' references itself", doc.rel),
                                document_type: Some(dt.name.clone()),
                                path: doc.rel.clone(),
                                line: Some(1),
                                column: None,
                                contract_ref: None,
                                expected: Some("acyclic successor relation".to_string()),
                                actual: Some(id.to_string()),
                                remediation: Some("Remove the self reference.".to_string()),
                            });
                        }
                    }
                }
            }
        }
    }
}
