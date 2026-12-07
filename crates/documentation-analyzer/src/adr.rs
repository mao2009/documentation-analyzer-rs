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

/// Front-matter keys that declare a successor for a superseded ADR.
const SUCCESSOR_KEYS: [&str; 4] = [
    "successor",
    "superseded-by",
    "superseded_by",
    "supersededBy",
];

/// Statuses that mark an ADR as no longer current for DOC107.
fn is_retired_status(status: &str) -> bool {
    matches!(
        status.trim().to_lowercase().as_str(),
        "deprecated" | "superseded" | "rejected"
    )
}

/// Split a front-matter reference list into individual ADR ids.
fn parse_id_list(value: &str) -> Vec<String> {
    value
        .split([',', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\'')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// Successor ids declared by an ADR (`successor` / `superseded-by` variants).
fn successor_ids(doc: &AnalyzedDocument) -> Vec<String> {
    SUCCESSOR_KEYS
        .iter()
        .filter_map(|k| doc.parsed.front_matter.get(*k))
        .flat_map(|v| parse_id_list(v))
        .collect()
}

/// Lexically normalize a relative path, resolving `.` and `..` without
/// touching the filesystem. Local copy of the traceability normalization so
/// this module stays independent of `trace.rs`.
fn lexical_normalize(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|p| p != "..") {
                    parts.pop();
                } else {
                    parts.push("..".to_string());
                }
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            Component::RootDir | Component::Prefix(_) => {
                parts.push(comp.as_os_str().to_string_lossy().to_string());
            }
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    parts.join("/")
}

/// Resolve a markdown link target from `source_rel` to a repo-relative path.
/// Returns `None` for external links, pure anchors, empty targets, or paths
/// that escape the repository root.
fn resolve_link_target(source_rel: &str, target: &str) -> Option<String> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
    {
        return None;
    }
    if target.starts_with('#') {
        return None;
    }
    let file_part = match target.split_once('#') {
        Some((f, _)) => f,
        None => target,
    };
    // Strip URL query strings before file resolution so `doc.md?x=1`
    // resolves like `doc.md` (consistent with trace.rs DOC009).
    let file_part = file_part.split('?').next().unwrap_or("").trim();
    if file_part.is_empty() {
        return None;
    }
    let base = Path::new(source_rel)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let normalized = lexical_normalize(&base.join(file_part));
    if normalized.is_empty() || normalized.starts_with("..") || Path::new(&normalized).is_absolute()
    {
        return None;
    }
    Some(normalized)
}

pub fn check_adr(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    // Global ADR index (all ADR-like types) for DOC107 link resolution.
    let mut adr_rel_to_status: BTreeMap<String, String> = BTreeMap::new();
    for doc in documents {
        let is_adr = doc.document_type.as_deref().is_some_and(|t| {
            contract
                .document_type(t)
                .is_some_and(|dt| is_adr_type(&dt.name))
        });
        if !is_adr {
            continue;
        }
        let status = doc
            .parsed
            .front_matter
            .get("status")
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();
        adr_rel_to_status.insert(doc.rel.clone(), status);
    }

    // DOC107: any document linking to a deprecated/superseded/rejected ADR.
    for doc in documents {
        for link in &doc.parsed.links {
            let Some(normalized) = resolve_link_target(&doc.rel, &link.target) else {
                continue;
            };
            if let Some(status) = adr_rel_to_status.get(&normalized) {
                if is_retired_status(status) {
                    diagnostics.push(Diagnostic {
                        id: "DOC107".to_string(),
                        severity: Severity::Error,
                        message: format!(
                            "link from '{}' targets retired ADR '{normalized}' (status '{status}')",
                            doc.rel
                        ),
                        document_type: doc.document_type.clone(),
                        path: doc.rel.clone(),
                        line: Some(link.line),
                        column: None,
                        contract_ref: None,
                        expected: Some("link to the current ADR".to_string()),
                        actual: Some(format!("{normalized} ({status})")),
                        remediation: Some(
                            "Link to the current (successor) ADR instead.".to_string(),
                        ),
                    });
                }
            }
        }
    }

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

        // DOC105: a superseded ADR must name an existing successor ADR.
        for doc in &adrs {
            let status = doc
                .parsed
                .front_matter
                .get("status")
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_default();
            if status != "superseded" {
                continue;
            }
            let successors = successor_ids(doc);
            let has_live = successors.iter().any(|s| ids.contains(s));
            if !has_live {
                diagnostics.push(Diagnostic {
                    id: "DOC105".to_string(),
                    severity: Severity::Error,
                    message: format!(
                        "superseded ADR '{}' must declare an existing successor",
                        doc.rel
                    ),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: Some(1),
                    column: None,
                    contract_ref: None,
                    expected: Some("existing successor ADR id".to_string()),
                    actual: Some(if successors.is_empty() {
                        "no successor declared".to_string()
                    } else {
                        successors.join(", ")
                    }),
                    remediation: Some(
                        "Add 'successor: <ADR-id>' pointing at an existing ADR.".to_string(),
                    ),
                });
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

        // DOC106: successor cycles of length > 1 via DFS over successor edges.
        let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for doc in &adrs {
            let Some(raw_id) = doc.parsed.front_matter.get("id") else {
                continue;
            };
            let id = raw_id.trim().to_string();
            if id.is_empty() || !ids.contains(&id) {
                continue;
            }
            let edges: Vec<String> = successor_ids(doc)
                .into_iter()
                .filter(|t| ids.contains(t) && t != &id)
                .collect();
            adjacency.insert(id, edges);
        }
        let in_cycle = find_cycle_members(&adjacency);
        for id in &in_cycle {
            if let Some(rel) = id_to_path.get(id) {
                diagnostics.push(Diagnostic {
                    id: "DOC106".to_string(),
                    severity: Severity::Error,
                    message: format!("ADR successor cycle detected involving '{id}' ({rel})"),
                    document_type: Some(dt.name.clone()),
                    path: rel.clone(),
                    line: Some(1),
                    column: None,
                    contract_ref: None,
                    expected: Some("acyclic successor relation".to_string()),
                    actual: Some(format!("cycle involving {id}")),
                    remediation: Some("Break the successor cycle.".to_string()),
                });
            }
        }
    }
}

/// History-aware ADR checks (DOC103/DOC104). Compares the base-revision
/// blob (`git show <base>:<path>`, fail-soft when unreadable) against the
/// worktree document for Modified changes:
/// - DOC103: an `accepted` ADR whose decision body changed. Front-matter-only
///   edits (typo fixes, metadata) are allowed; body changes require a new
///   superseding ADR.
/// - DOC104: a status change not permitted by the type's `statusTransitions`
///   map. Types without a map allow any transition (documented).
///
/// Only ADR-like document types are examined.
pub fn check_adr_history(
    root: &Path,
    base: &str,
    contract: &Contract,
    changes: &[crate::git::FileChange],
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let by_rel: std::collections::BTreeMap<&str, &AnalyzedDocument> =
        documents.iter().map(|d| (d.rel.as_str(), d)).collect();
    for c in changes {
        if c.status != crate::git::ChangeStatus::Modified {
            continue;
        }
        let Some(doc) = by_rel.get(c.path.as_str()) else {
            continue;
        };
        let Some(type_name) = &doc.document_type else {
            continue;
        };
        let Some(dt) = contract.document_type(type_name) else {
            continue;
        };
        if !is_adr_type(&dt.name) {
            continue;
        }
        let Some(base_text) = crate::git::show_blob(root, base, &c.path) else {
            continue;
        };
        let base_parsed = crate::markdown::parse_markdown(&base_text);
        let base_status = base_parsed
            .front_matter
            .get("status")
            .map(|s| s.trim())
            .unwrap_or("");
        let head_status = doc
            .parsed
            .front_matter
            .get("status")
            .map(|s| s.trim())
            .unwrap_or("");
        // DOC103: accepted ADR body is immutable.
        if base_status == "accepted" && body_text_changed(&base_parsed, &doc.parsed) {
            diagnostics.push(Diagnostic {
                id: "DOC103".to_string(),
                severity: Severity::Error,
                message: format!(
                    "accepted ADR '{}' body was modified; supersede it with a new ADR instead",
                    doc.rel
                ),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: None,
                column: None,
                contract_ref: None,
                expected: Some("immutable accepted decision body".to_string()),
                actual: Some("body changed".to_string()),
                remediation: Some(
                    "Revert the body edit, or create a new ADR that supersedes this one."
                        .to_string(),
                ),
            });
        }
        // DOC104: status transitions must follow the declared map.
        if !base_status.is_empty() && !head_status.is_empty() && base_status != head_status {
            let allowed = dt
                .status_transitions
                .as_ref()
                .and_then(|m| m.get(base_status))
                .is_some_and(|targets| targets.iter().any(|t| t == head_status));
            let has_map = dt.status_transitions.is_some();
            if has_map && !allowed {
                diagnostics.push(Diagnostic {
                    id: "DOC104".to_string(),
                    severity: Severity::Error,
                    message: format!(
                        "invalid status transition '{base_status}' -> '{head_status}' in {}",
                        doc.rel
                    ),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: Some(1),
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}].statusTransitions", dt.name)),
                    expected: Some("transition permitted by statusTransitions".to_string()),
                    actual: Some(format!("{base_status} -> {head_status}")),
                    remediation: Some(
                        "Use a permitted transition or amend the contract with Owner approval."
                            .to_string(),
                    ),
                });
            }
        }
    }
}

/// Whitespace-insensitive comparison of section titles + bodies.
fn body_text_changed(
    base: &crate::markdown::ParsedMarkdown,
    head: &crate::markdown::ParsedMarkdown,
) -> bool {
    fn normalized(parsed: &crate::markdown::ParsedMarkdown) -> String {
        parsed
            .sections
            .iter()
            .map(|s| format!("{} {}", s.title, s.body))
            .collect::<Vec<_>>()
            .join("\n")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
    normalized(base) != normalized(head)
}

/// DFS over successor edges; returns the sorted set of ADR ids that lie on a
/// directed cycle of length > 1. Self-edges are ignored here (reported as
/// length-1 cycles by the caller).
fn find_cycle_members(adjacency: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut in_cycle: BTreeSet<String> = BTreeSet::new();

    fn dfs<'a>(
        node: &'a str,
        adjacency: &'a BTreeMap<String, Vec<String>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        in_cycle: &mut BTreeSet<String>,
    ) {
        state.insert(node, 1);
        stack.push(node);
        if let Some(neighbors) = adjacency.get(node) {
            for neighbor in neighbors {
                let neighbor: &'a str = adjacency
                    .get_key_value(neighbor)
                    .map(|(k, _)| k.as_str())
                    .unwrap_or(neighbor.as_str());
                match state.get(neighbor).copied().unwrap_or(0) {
                    0 => dfs(neighbor, adjacency, state, stack, in_cycle),
                    1 => {
                        if let Some(pos) = stack.iter().position(|s| *s == neighbor) {
                            let cycle = &stack[pos..];
                            if cycle.len() > 1 {
                                for id in cycle {
                                    in_cycle.insert((*id).to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
    }

    let keys: Vec<String> = adjacency.keys().cloned().collect();
    for key in &keys {
        let key_ref: &str = adjacency
            .get_key_value(key)
            .map(|(k, _)| k.as_str())
            .unwrap_or(key.as_str());
        if state.get(key_ref).copied().unwrap_or(0) == 0 {
            dfs(key_ref, adjacency, &mut state, &mut stack, &mut in_cycle);
        }
    }
    in_cycle
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;
    use std::path::PathBuf;

    fn test_contract() -> Contract {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [
                {"name": "adr", "paths": ["docs/adr/*.md"]}
            ]
        }))
        .expect("test contract")
    }

    fn make_doc(rel: &str, doc_type: &str, md: &str) -> AnalyzedDocument {
        AnalyzedDocument {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            document_type: Some(doc_type.to_string()),
            parsed: parse_markdown(md),
        }
    }

    #[test]
    fn superseded_without_successor_emits_doc105() {
        let contract = test_contract();
        let doc = make_doc(
            "docs/adr/0001-old.md",
            "adr",
            "---\nid: ADR-1\nstatus: superseded\n---\n\n# Title\n\nbody\n",
        );
        let docs = vec![doc];
        let mut diagnostics = Vec::new();
        check_adr(&contract, &docs, &mut diagnostics);
        assert!(
            diagnostics.iter().any(|d| d.id == "DOC105"),
            "expected DOC105, got {diagnostics:?}"
        );
    }

    #[test]
    fn superseded_with_successor_is_clean_for_doc105() {
        let contract = test_contract();
        let old = make_doc(
            "docs/adr/0001-old.md",
            "adr",
            "---\nid: ADR-1\nstatus: superseded\nsuccessor: ADR-2\n---\n\n# Title\n\nbody\n",
        );
        let new = make_doc(
            "docs/adr/0002-new.md",
            "adr",
            "---\nid: ADR-2\nstatus: accepted\n---\n\n# Title\n\nbody\n",
        );
        let docs = vec![old, new];
        let mut diagnostics = Vec::new();
        check_adr(&contract, &docs, &mut diagnostics);
        assert!(
            !diagnostics.iter().any(|d| d.id == "DOC105"),
            "unexpected DOC105, got {diagnostics:?}"
        );
    }

    #[test]
    fn link_to_deprecated_adr_emits_doc107() {
        let contract = test_contract();
        let target = make_doc(
            "docs/adr/0001-old.md",
            "adr",
            "---\nid: ADR-1\nstatus: deprecated\n---\n\n# Title\n\nbody\n",
        );
        let linker = make_doc(
            "docs/adr/0002-new.md",
            "adr",
            "---\nid: ADR-2\nstatus: proposed\n---\n\n# Title\n\nSee [old](0001-old.md).\n",
        );
        let docs = vec![target, linker];
        let mut diagnostics = Vec::new();
        check_adr(&contract, &docs, &mut diagnostics);
        assert!(
            diagnostics
                .iter()
                .any(|d| d.id == "DOC107" && d.path == "docs/adr/0002-new.md"),
            "expected DOC107 on linker, got {diagnostics:?}"
        );
    }

    #[test]
    fn successor_two_cycle_emits_doc106_for_both() {
        let contract = test_contract();
        let a = make_doc(
            "docs/adr/0001-a.md",
            "adr",
            "---\nid: ADR-A\nstatus: proposed\nsuccessor: ADR-B\n---\n\n# Title\n\nbody\n",
        );
        let b = make_doc(
            "docs/adr/0002-b.md",
            "adr",
            "---\nid: ADR-B\nstatus: proposed\nsuccessor: ADR-A\n---\n\n# Title\n\nbody\n",
        );
        let docs = vec![a, b];
        let mut diagnostics = Vec::new();
        check_adr(&contract, &docs, &mut diagnostics);
        let cycle: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.id == "DOC106" && d.message.contains("cycle"))
            .collect();
        assert_eq!(
            cycle.len(),
            2,
            "expected 2 cycle DOC106, got {diagnostics:?}"
        );
    }
}
