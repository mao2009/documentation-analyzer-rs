//! Traceability checks (DOC009 / DOC301 subset for P0).
//!
//! - Local relative links must resolve to an existing file in the repo.
//! - External (http/https) links are never fetched (no network by default).
//! - `file#anchor` anchors are validated case-insensitively against the
//!   target document's headings when the target is classified markdown.

use std::path::Path;

use documentation_contract::Contract;

use crate::markdown::normalize_heading;
use crate::{AnalyzedDocument, Diagnostic, Severity};

pub fn check_traceability(
    root: &Path,
    _contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    // Index classified docs by rel path for quick lookup.
    let known: std::collections::BTreeMap<&str, &AnalyzedDocument> =
        documents.iter().map(|d| (d.rel.as_str(), d)).collect();

    for doc in documents {
        if doc.document_type.is_none() {
            continue;
        }
        // Deduplicate identical targets per file to avoid spam.
        let mut seen = std::collections::BTreeSet::new();
        for link in &doc.parsed.links {
            let target = link.target.trim();
            if target.is_empty() {
                continue; // handled by DOC009-empty in rules.rs
            }
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
            {
                continue; // external: no network by default
            }
            if target.starts_with('#') {
                // In-document anchor.
                let anchor = target.trim_start_matches('#');
                if !anchor_exists(&doc.parsed.sections, anchor) && !seen.insert(target.to_string())
                {
                    continue;
                }
                if !anchor_exists(&doc.parsed.sections, anchor) {
                    diagnostics.push(Diagnostic {
                        id: "DOC009".to_string(),
                        severity: Severity::Error,
                        message: format!("broken anchor '{target}' in {}", doc.rel),
                        document_type: doc.document_type.clone(),
                        path: doc.rel.clone(),
                        line: Some(link.line),
                        column: None,
                        contract_ref: None,
                        expected: Some("existing section anchor".to_string()),
                        actual: Some(target.to_string()),
                        remediation: Some("Fix the anchor or add the missing section.".to_string()),
                    });
                }
                continue;
            }
            let (file_part, anchor) = match target.split_once('#') {
                Some((f, a)) => (f, Some(a)),
                None => (target, None),
            };
            if file_part.is_empty() {
                continue;
            }
            // Resolve relative to the doc's directory, lexically normalizing
            // `.` and `..` so legitimate parent traversal works. Only a
            // normalized path that still escapes the root is an error.
            let base = Path::new(&doc.rel)
                .parent()
                .unwrap_or_else(|| Path::new(""));
            let joined = base.join(file_part);
            let normalized = lexical_normalize(&joined);
            if normalized.starts_with("..") || Path::new(&normalized).is_absolute() {
                diagnostics.push(Diagnostic {
                    id: "DOC009".to_string(),
                    severity: Severity::Error,
                    message: format!("link escapes repository: '{target}' in {}", doc.rel),
                    document_type: doc.document_type.clone(),
                    path: doc.rel.clone(),
                    line: Some(link.line),
                    column: None,
                    contract_ref: None,
                    expected: Some("in-repository path".to_string()),
                    actual: Some(target.to_string()),
                    remediation: Some("Point the link inside the repository.".to_string()),
                });
                continue;
            }
            let exists_on_disk = root.join(&normalized).is_file();
            let known_target = known.get(normalized.as_str());
            if !exists_on_disk && known_target.is_none() {
                if !seen.insert(target.to_string()) {
                    continue;
                }
                diagnostics.push(Diagnostic {
                    id: "DOC009".to_string(),
                    severity: Severity::Error,
                    message: format!("broken link '{target}' in {}", doc.rel),
                    document_type: doc.document_type.clone(),
                    path: doc.rel.clone(),
                    line: Some(link.line),
                    column: None,
                    contract_ref: None,
                    expected: Some("existing file".to_string()),
                    actual: Some(target.to_string()),
                    remediation: Some("Fix the path or create the target document.".to_string()),
                });
                continue;
            }
            if let (Some(anchor), Some(target_doc)) = (anchor, known_target) {
                if !anchor_exists(&target_doc.parsed.sections, anchor) {
                    diagnostics.push(Diagnostic {
                        id: "DOC009".to_string(),
                        severity: Severity::Error,
                        message: format!("broken anchor '{target}' in {}", doc.rel),
                        document_type: doc.document_type.clone(),
                        path: doc.rel.clone(),
                        line: Some(link.line),
                        column: None,
                        contract_ref: None,
                        expected: Some("existing section anchor".to_string()),
                        actual: Some(target.to_string()),
                        remediation: Some("Fix the anchor or add the missing section.".to_string()),
                    });
                }
            }
            // DOC301: required references are P1 (contract has no
            // requiredReferences field yet); missing-link detection above is
            // the P0 subset.
        }
    }
}

/// Lexically normalize a relative path, resolving `.` and `..` without
/// touching the filesystem (symlinks are never followed by the walker, and
/// targets are verified with `root.join(normalized).is_file()`).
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
                parts.push(comp.as_os_str().to_string_lossy().to_string())
            }
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    parts.join("/")
}

fn anchor_exists(sections: &[crate::markdown::Section], anchor: &str) -> bool {
    let norm = |s: &str| {
        s.to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '-' })
            .collect::<String>()
    };
    let want = norm(&normalize_heading(anchor));
    let want_raw = normalize_heading(anchor);
    sections.iter().any(|s| {
        norm(&s.title) == want
            || normalize_heading(&s.title) == want_raw
            || normalize_heading(&s.title).replace(' ', "-") == anchor.to_lowercase()
    })
}
