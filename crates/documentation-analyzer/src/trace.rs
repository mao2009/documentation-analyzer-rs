//! Traceability checks (DOC009 / DOC301 subset for P0).
//!
//! - Local relative links and `![image]` targets must resolve to an
//!   existing file in the repo. Images are parsed into their own vec (see
//!   `markdown::ParsedMarkdown::images`) and checked here with DOC009
//!   semantics, but reported with image-specific wording.
//! - External (http/https) links are never fetched (no network by default).
//! - `file#anchor` anchors are validated case-insensitively against the
//!   target document's headings when the target is classified markdown.

use std::path::Path;

use documentation_contract::Contract;

use crate::markdown::normalize_heading;
use crate::{AnalyzedDocument, Diagnostic, Severity};

pub fn check_traceability(
    root: &Path,
    contract: &Contract,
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
        // Deduplicate identical targets per file to avoid spam. Links and
        // images carry separate dedup sets so a path used both as a link
        // and as an image reports each broken use once, with its own
        // wording.
        let mut seen_links = std::collections::BTreeSet::new();
        for link in &doc.parsed.links {
            check_target(
                root,
                &known,
                doc,
                &link.target,
                link.line,
                false,
                &mut seen_links,
                diagnostics,
            );
        }
        let mut seen_images = std::collections::BTreeSet::new();
        // ADR 0007: image existence is opt-in via freshness.checkImages.
        // Link checks above always apply; images are skipped entirely
        // when the sub-check is off so existing contracts are unaffected.
        if contract.freshness.as_ref().is_some_and(|f| f.check_images) {
            for image in &doc.parsed.images {
                check_target(
                    root,
                    &known,
                    doc,
                    &image.target,
                    image.line,
                    true,
                    &mut seen_images,
                    diagnostics,
                );
            }
        }
    }
}

/// Check one link (`is_image == false`) or image target with DOC009
/// semantics. Image diagnostics keep the same id, severity, and
/// `expected` values, but use image-specific `message` wording
/// (`broken image reference '...'`) so authors can tell the reference
/// kind apart.
#[allow(clippy::too_many_arguments)]
fn check_target(
    root: &Path,
    known: &std::collections::BTreeMap<&str, &AnalyzedDocument>,
    doc: &AnalyzedDocument,
    raw_target: &str,
    line: u32,
    is_image: bool,
    seen: &mut std::collections::BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let target = raw_target.trim();
    // Noun used for escape diagnostics so images read as images.
    let noun = if is_image { "image" } else { "link" };
    if target.is_empty() {
        return; // handled by DOC009-empty in rules.rs (links only)
    }
    // External links are never fetched (no network by default).
    // http/https/mailto keep their historical prefix check; any other
    // URI scheme (ftp:, tel:, data:, file:, custom:, ...) is also
    // treated as external and skipped.
    if target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
    {
        return; // external: no network by default
    }
    if link_scheme(target).is_some() {
        return; // external-skipped: non-local scheme
    }
    if target.starts_with('#') {
        // In-document anchor.
        let anchor = target.trim_start_matches('#');
        if !anchor_exists(&doc.parsed.sections, anchor) && !seen.insert(target.to_string()) {
            return;
        }
        if !anchor_exists(&doc.parsed.sections, anchor) {
            diagnostics.push(Diagnostic {
                id: "DOC009".to_string(),
                severity: Severity::Error,
                message: format!("broken anchor '{target}' in {}", doc.rel),
                document_type: doc.document_type.clone(),
                path: doc.rel.clone(),
                line: Some(line),
                column: None,
                contract_ref: None,
                expected: Some("existing section anchor".to_string()),
                actual: Some(target.to_string()),
                remediation: Some("Fix the anchor or add the missing section.".to_string()),
            });
        }
        return;
    }
    let (raw_file_part, anchor) = match target.split_once('#') {
        Some((f, a)) => (f, Some(a)),
        None => (target, None),
    };
    // Strip URL query strings (?..) before file resolution so
    // `doc.md?x=1` and `doc.md?x=1#anchor` resolve to `doc.md`.
    let file_part = raw_file_part.split('?').next().unwrap_or("");
    if file_part.is_empty() {
        return;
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
            message: format!("{noun} escapes repository: '{target}' in {}", doc.rel),
            document_type: doc.document_type.clone(),
            path: doc.rel.clone(),
            line: Some(line),
            column: None,
            contract_ref: None,
            expected: Some("in-repository path".to_string()),
            actual: Some(target.to_string()),
            remediation: Some("Point the link inside the repository.".to_string()),
        });
        return;
    }
    let exists_on_disk = is_regular_file(root, &normalized);
    let known_target = known.get(normalized.as_str());
    if !exists_on_disk && known_target.is_none() {
        if !seen.insert(target.to_string()) {
            return;
        }
        let (message, remediation) = if is_image {
            (
                format!("broken image reference '{target}' in {}", doc.rel),
                "Fix the path or add the missing image.",
            )
        } else {
            (
                format!("broken link '{target}' in {}", doc.rel),
                "Fix the path or create the target document.",
            )
        };
        diagnostics.push(Diagnostic {
            id: "DOC009".to_string(),
            severity: Severity::Error,
            message,
            document_type: doc.document_type.clone(),
            path: doc.rel.clone(),
            line: Some(line),
            column: None,
            contract_ref: None,
            expected: Some("existing file".to_string()),
            actual: Some(target.to_string()),
            remediation: Some(remediation.to_string()),
        });
        return;
    }
    if let (Some(anchor), Some(target_doc)) = (anchor, known_target) {
        if !anchor_exists(&target_doc.parsed.sections, anchor) {
            diagnostics.push(Diagnostic {
                id: "DOC009".to_string(),
                severity: Severity::Error,
                message: format!("broken anchor '{target}' in {}", doc.rel),
                document_type: doc.document_type.clone(),
                path: doc.rel.clone(),
                line: Some(line),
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

/// Returns the URI scheme (lowercased) when `target` starts with
/// `<scheme>:` per RFC 3986 (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
/// Query (`?...`) and fragment (`#...`) suffixes are ignored for detection.
/// Bare relative paths (`docs/a.md`, `./a.md`, `../a.md`, `#anchor`, `/x`)
/// have no scheme and return `None`.
fn link_scheme(target: &str) -> Option<String> {
    let end = target
        .find(['?', '#'])
        .map_or(target.len(), |i| i.min(target.len()));
    let head = &target[..end];
    let (scheme, _) = head.split_once(':')?;
    // A colon preceded by `/` belongs to the path (or port), not a scheme.
    if scheme.contains('/') {
        return None;
    }
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !scheme
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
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

/// True only for non-symlink regular files (consistent with discovery's
/// never-follow-symlinks rule). `Path::is_file` follows symlinks, which
/// would let a linked-out target satisfy resolution.
fn is_regular_file(root: &Path, rel: &str) -> bool {
    let full = root.join(rel);
    match std::fs::symlink_metadata(&full) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_file(),
        Err(_) => false,
    }
}

/// GitHub-style slug comparison: lowercase, non-alphanumerics become
/// `-`, runs collapse to one, edge dashes trimmed. This accepts both the
/// exact GitHub slug and common loose variants (`"A / B"` links as `a-b`),
/// deterministically. Deliberately lenient: anchor checking is a typo net,
/// not a slug-conformance gate (false negatives are worse than the
/// residual imprecision, and the rule is documented).
fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = true; // trim leading dashes
    for c in s.to_lowercase().chars() {
        if c.is_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn anchor_exists(sections: &[crate::markdown::Section], anchor: &str) -> bool {
    let want = slug(&normalize_heading(anchor));
    let want_raw = normalize_heading(anchor);
    sections.iter().any(|s| {
        slug(&s.title) == want
            || normalize_heading(&s.title) == want_raw
            || slug(&normalize_heading(&s.title).replace(' ', "-")) == want
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;
    use std::path::PathBuf;

    fn test_contract() -> Contract {
        Contract {
            schema_version: 1,
            document_types: Vec::new(),
            change_requirements: Vec::new(),
            protected: documentation_contract::ProtectedConfig::default(),
            exceptions: Vec::new(),
            over_documentation: None,
            value_assertions: Vec::new(),
            // Image tests exercise the opt-in check with the sub-check
            // enabled; the off-by-default case has its own test below.
            freshness: Some(documentation_contract::FreshnessConfig {
                check_images: true,
                ..Default::default()
            }),
            markdown_tables: Vec::new(),
            id_traceability: Vec::new(),
            table_comparisons: Vec::new(),
        }
    }

    fn classified_doc(rel: &str, body: &str) -> AnalyzedDocument {
        AnalyzedDocument {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            document_type: Some("spec".to_string()),
            parsed: parse_markdown(body),
        }
    }

    fn doc009(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags.iter().filter(|d| d.id == "DOC009").collect()
    }

    #[test]
    fn query_string_stripped_before_file_resolution() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("other.md"), "# Other\n").expect("write target");
        let doc = classified_doc("a.md", "see [other](other.md?foo=bar)\n");
        let target = classified_doc("other.md", "# Other\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc, target], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "query link should resolve: {diags:#?}"
        );
    }

    #[test]
    fn query_and_fragment_resolve_to_file_and_anchor() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("other.md"),
            "# Other\n\n## Details\n\ntext\n",
        )
        .expect("write target");
        let target = classified_doc("other.md", "# Other\n\n## Details\n\ntext\n");
        let doc = classified_doc("a.md", "see [d](other.md?x=1#details)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc, target], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "query+fragment link should resolve: {diags:#?}"
        );
        // A query string does not hide a genuinely missing file.
        let missing = classified_doc("a.md", "see [m](missing.md?x=1)\n");
        let mut diags2 = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[missing], &mut diags2);
        assert_eq!(doc009(&diags2).len(), 1);
    }

    #[test]
    fn non_http_schemes_skipped_as_external() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc(
            "a.md",
            "a [a](ftp://example.com/x.md) b [b](tel:+123) c [c](data:text/plain,hi) d [d](file:///etc/passwd) e [e](custom-thing:payload)\n",
        );
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "schemed links should be external-skipped: {diags:#?}"
        );
    }

    #[test]
    fn parent_escape_stays_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("docs/a.md", "see [x](../../outside.md)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        let found = doc009(&diags);
        assert_eq!(found.len(), 1, "expected escape error: {diags:#?}");
        assert!(found[0].message.contains("escapes"));
        // A query suffix does not smuggle an escape past the guard.
        let doc2 = classified_doc("docs/a.md", "see [x](../../outside.md?x=1)\n");
        let mut diags2 = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc2], &mut diags2);
        let found2 = doc009(&diags2);
        assert_eq!(found2.len(), 1, "expected escape error: {diags2:#?}");
        assert!(found2[0].message.contains("escapes"));
    }

    #[test]
    fn legit_parent_traversal_still_resolves() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("docs")).expect("mkdir docs");
        std::fs::write(dir.path().join("sibling.md"), "# Sibling\n").expect("write target");
        let doc = classified_doc("docs/a.md", "see [s](../sibling.md)\n");
        let target = classified_doc("sibling.md", "# Sibling\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc, target], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "legit parent traversal should resolve: {diags:#?}"
        );
    }

    #[test]
    fn link_scheme_detection() {
        assert_eq!(link_scheme("ftp://example.com/x"), Some("ftp".to_string()));
        assert_eq!(link_scheme("TEL:+123"), Some("tel".to_string()));
        assert_eq!(link_scheme("file:///etc/passwd"), Some("file".to_string()));
        assert_eq!(link_scheme("other.md"), None);
        assert_eq!(link_scheme("other.md?x=1"), None);
        assert_eq!(link_scheme("other.md#sec"), None);
        assert_eq!(link_scheme("#sec"), None);
        assert_eq!(link_scheme("./a/b.md"), None);
    }

    #[test]
    fn missing_image_target_is_doc009() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("a.md", "![logo](assets/missing.png)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        let found = doc009(&diags);
        assert_eq!(found.len(), 1, "missing image should be DOC009: {diags:#?}");
        assert_eq!(found[0].severity, Severity::Error);
        assert!(
            found[0]
                .message
                .contains("broken image reference 'assets/missing.png'"),
            "image-specific wording: {}",
            found[0].message
        );
        assert_eq!(found[0].expected.as_deref(), Some("existing file"));
    }

    #[test]
    fn existing_image_target_passes() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("assets")).expect("mkdir assets");
        std::fs::write(dir.path().join("assets/logo.png"), "fake-png").expect("write image");
        let doc = classified_doc("a.md", "![logo](assets/logo.png)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "existing image should resolve: {diags:#?}"
        );
    }

    #[test]
    fn external_and_data_images_are_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc(
            "a.md",
            "![a](https://example.com/a.png) ![b](data:image/png;base64,AAAA)\n",
        );
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "external/data images are never fetched: {diags:#?}"
        );
    }

    #[test]
    fn image_in_code_block_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("a.md", "```md\n![fake](missing.png)\n```\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        assert!(
            doc009(&diags).is_empty(),
            "code-block images are not structure: {diags:#?}"
        );
    }

    #[test]
    fn image_and_link_to_same_missing_target_report_separately() {
        // Links and images deduplicate independently: the same missing
        // path used both ways reports once per reference kind, each with
        // its own wording.
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("a.md", "[x](gone.png)\n\n![y](gone.png)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        let found = doc009(&diags);
        assert_eq!(found.len(), 2, "both uses report: {diags:#?}");
        let messages: Vec<_> = found.iter().map(|d| d.message.as_str()).collect();
        assert!(
            messages
                .iter()
                .any(|m| m.contains("broken link 'gone.png'")),
            "link wording: {messages:?}"
        );
        assert!(
            messages
                .iter()
                .any(|m| m.contains("broken image reference 'gone.png'")),
            "image wording: {messages:?}"
        );
    }

    #[test]
    fn images_skipped_when_check_images_off() {
        // ADR 0007: image existence is opt-in. Without
        // freshness.checkImages even a missing image target reports
        // nothing, so existing contracts are unaffected.
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("a.md", "![logo](assets/missing.png)\n");
        let off = Contract {
            freshness: None,
            ..test_contract()
        };
        let mut diags = Vec::new();
        check_traceability(dir.path(), &off, &[doc], &mut diags);
        assert!(doc009(&diags).is_empty(), "images are opt-in: {diags:#?}");
    }

    #[test]
    fn image_escape_stays_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let doc = classified_doc("docs/a.md", "![x](../../outside.png)\n");
        let mut diags = Vec::new();
        check_traceability(dir.path(), &test_contract(), &[doc], &mut diags);
        let found = doc009(&diags);
        assert_eq!(found.len(), 1, "expected escape error: {diags:#?}");
        assert!(
            found[0].message.contains("image escapes repository"),
            "image-specific escape wording: {}",
            found[0].message
        );
    }
}
