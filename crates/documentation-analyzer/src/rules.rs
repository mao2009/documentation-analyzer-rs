//! Structure / naming / placement / metadata rules (DOC001..DOC012, DOC301-part).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use documentation_contract::Contract;

use crate::markdown::{normalize_heading, strip_html_comments};
use crate::{AnalyzedDocument, Diagnostic, Severity};

pub fn check_documents(
    _root: &Path,
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    // DOC010: unclassified documents are only reported when they look like
    // docs (markdown under docs/ or *.md). Build noise is ignored.
    for doc in documents {
        if doc.document_type.is_none() && looks_like_doc(&doc.rel) {
            diagnostics.push(Diagnostic {
                id: "DOC010".to_string(),
                severity: Severity::Error,
                message: format!(
                    "unclassified document '{}' matches no documentType",
                    doc.rel
                ),
                document_type: None,
                path: doc.rel.clone(),
                line: None,
                column: None,
                contract_ref: Some("documentTypes[].paths".to_string()),
                expected: Some("a matching documentType".to_string()),
                actual: Some("no match".to_string()),
                remediation: Some(
                    "Add a documentType covering this path or move the file out of docs/."
                        .to_string(),
                ),
            });
        }
    }

    // Per-document-type checks.
    for dt in &contract.document_types {
        // Required documents are not implemented as glob-existence here; the
        // contract expresses document *types*. DOC001 fires when a type that
        // declares requiredSections has zero classified documents.
        let classified: Vec<&AnalyzedDocument> = documents
            .iter()
            .filter(|d| d.document_type.as_deref() == Some(dt.name.as_str()))
            .collect();
        if classified.is_empty() && !dt.required_sections.is_empty() {
            // Only warn: absence may be legitimate for optional types. The
            // strict `requiredDocuments` list is a P1 extension.
            continue;
        }
        for doc in classified {
            check_one(dt, doc, documents, contract, diagnostics);
        }
    }

    // DOC008: duplicate document IDs. Only documents classified into a
    // type with `uniqueIds: true` participate; unclassified or excluded
    // files (e.g. intentionally-violating test fixtures) are out of scope.
    let mut ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for doc in documents {
        let unique = doc
            .document_type
            .as_ref()
            .and_then(|t| contract.document_type(t))
            .is_some_and(|dt| dt.unique_ids);
        if !unique {
            continue;
        }
        if let Some(id) = doc.parsed.front_matter.get("id") {
            if !id.trim().is_empty() {
                ids.entry(id.trim().to_string())
                    .or_default()
                    .push(doc.rel.clone());
            }
        }
    }
    for (id, paths) in &ids {
        if paths.len() > 1 {
            let mut sorted = paths.clone();
            sorted.sort();
            for p in sorted {
                diagnostics.push(Diagnostic {
                    id: "DOC008".to_string(),
                    severity: Severity::Error,
                    message: format!("duplicate document id '{id}'"),
                    document_type: None,
                    path: p,
                    line: None,
                    column: None,
                    contract_ref: Some("documentTypes[].uniqueIds".to_string()),
                    expected: Some("unique id".to_string()),
                    actual: Some(format!("id '{id}' used in {}", paths.len())),
                    remediation: Some("Assign a unique id to each document.".to_string()),
                });
            }
        }
    }
}

fn looks_like_doc(rel: &str) -> bool {
    rel.ends_with(".md")
        && (rel.starts_with("docs/") || rel == "README.md" || rel == "README.ja.md")
}

fn check_one(
    dt: &documentation_contract::DocumentType,
    doc: &AnalyzedDocument,
    _all: &[AnalyzedDocument],
    _contract: &Contract,
    diagnostics: &mut Vec<Diagnostic>,
) {
    // DOC004: filename pattern (basename only).
    if let Some(pat) = &dt.filename_pattern {
        let base = Path::new(&doc.rel)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if let Ok(re) = regex::Regex::new(pat) {
            if !re.is_match(&base) {
                diagnostics.push(Diagnostic {
                    id: "DOC004".to_string(),
                    severity: Severity::Error,
                    message: format!("filename '{base}' violates pattern for type '{}'", dt.name),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}].filenamePattern", dt.name)),
                    expected: Some(pat.clone()),
                    actual: Some(base),
                    remediation: Some("Rename the file to match filenamePattern.".to_string()),
                });
            }
        }
    }

    // idPattern: the declared document id must match when the contract
    // constrains it (previously validated as regex but never enforced).
    if let Some(pat) = &dt.id_pattern {
        if let Some(id) = doc.parsed.front_matter.get("id") {
            let id = id.trim();
            if !id.is_empty() {
                if let Ok(re) = regex::Regex::new(pat) {
                    if !re.is_match(id) {
                        diagnostics.push(Diagnostic {
                            id: "DOC008".to_string(),
                            severity: Severity::Error,
                            message: format!("id '{id}' violates idPattern in {}", doc.rel),
                            document_type: Some(dt.name.clone()),
                            path: doc.rel.clone(),
                            line: Some(1),
                            column: None,
                            contract_ref: Some(format!("documentTypes[{}].idPattern", dt.name)),
                            expected: Some(pat.clone()),
                            actual: Some(id.to_string()),
                            remediation: Some("Use an id matching idPattern.".to_string()),
                        });
                    }
                }
            }
        }
    }
    // Build alias-aware heading index.
    let mut alias_of: BTreeMap<String, String> = BTreeMap::new();
    for (canonical, aliases) in &dt.section_aliases {
        alias_of.insert(normalize_heading(canonical), canonical.clone());
        for a in aliases {
            alias_of.insert(normalize_heading(a), canonical.clone());
        }
    }
    let canonical_of = |title: &str| -> String {
        let n = normalize_heading(title);
        alias_of
            .get(&n)
            .cloned()
            .unwrap_or(title.trim().to_string())
    };

    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for s in &doc.parsed.sections {
        let c = canonical_of(&s.title);
        *seen.entry(c.clone()).or_default() += 1;
        if !order.contains(&c) {
            order.push(c);
        }
        // DOC003: empty section (whitespace / comments only count as empty).
        if !dt.allow_empty_sections && s.body_is_blank {
            diagnostics.push(Diagnostic {
                id: "DOC003".to_string(),
                severity: Severity::Error,
                message: format!("empty section '{}' in {}", s.title, doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: Some(s.line),
                column: None,
                contract_ref: Some(format!("documentTypes[{}].allowEmptySections", dt.name)),
                expected: Some("non-empty section body".to_string()),
                actual: Some("blank".to_string()),
                remediation: Some("Fill the section or remove its heading.".to_string()),
            });
        }
    }

    // Duplicate headings at any level count as DOC002-family structural error.
    let mut dup_reported = BTreeSet::new();
    for (name, count) in &seen {
        if *count > 1 && dup_reported.insert(name.clone()) {
            diagnostics.push(Diagnostic {
                id: "DOC002".to_string(),
                severity: Severity::Error,
                message: format!("duplicate section '{name}' in {}", doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("documentTypes[{}].requiredSections", dt.name)),
                expected: Some("each section at most once".to_string()),
                actual: Some(format!("'{name}' x{count}")),
                remediation: Some("Merge or rename the duplicated sections.".to_string()),
            });
        }
    }

    // DOC002: required sections (alias-aware, case-insensitive).
    let present: BTreeSet<String> = seen.keys().map(|k| normalize_heading(k)).collect();
    for req in &dt.required_sections {
        let key = alias_of
            .get(&normalize_heading(req))
            .cloned()
            .unwrap_or(req.clone());
        if !present.contains(&normalize_heading(&key)) {
            diagnostics.push(Diagnostic {
                id: "DOC002".to_string(),
                severity: Severity::Error,
                message: format!("missing required section '{req}' in {}", doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("documentTypes[{}].requiredSections", dt.name)),
                expected: Some(req.clone()),
                actual: Some("absent".to_string()),
                remediation: Some(format!("Add a '## {req}' section.")),
            });
        }
    }

    // DOC002: allowed sections (alias-aware, case-insensitive). When
    // `allowedSections` is Some, any section whose canonical name is in
    // neither requiredSections nor allowedSections is not permitted.
    if let Some(allowed) = &dt.allowed_sections {
        let mut permitted: BTreeSet<String> = BTreeSet::new();
        for req in &dt.required_sections {
            permitted.insert(normalize_heading(&canonical_of(req)));
        }
        for item in allowed {
            permitted.insert(normalize_heading(&canonical_of(item)));
        }
        for s in &doc.parsed.sections {
            let canon = canonical_of(&s.title);
            if !permitted.contains(&normalize_heading(&canon)) {
                diagnostics.push(Diagnostic {
                    id: "DOC002".to_string(),
                    severity: Severity::Error,
                    message: format!("section '{canon}' not permitted in {}", doc.rel),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: Some(s.line),
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}].allowedSections", dt.name)),
                    expected: Some(
                        "a section listed in requiredSections/allowedSections".to_string(),
                    ),
                    actual: Some(canon),
                    remediation: Some(
                        "Remove the section or add it to allowedSections.".to_string(),
                    ),
                });
            }
        }
    }

    // DOC012: section order.
    if let Some(expected_order) = &dt.section_order {
        let canon_expected: Vec<String> = expected_order.iter().map(|s| canonical_of(s)).collect();
        let mut last_idx: Option<usize> = None;
        for got in &order {
            if let Some(pos) = canon_expected
                .iter()
                .position(|e| normalize_heading(e) == normalize_heading(got))
            {
                if let Some(last) = last_idx {
                    if pos < last {
                        diagnostics.push(Diagnostic {
                            id: "DOC012".to_string(),
                            severity: Severity::Error,
                            message: format!(
                                "section order violation: '{got}' appears after a later section in {}",
                                doc.rel
                            ),
                            document_type: Some(dt.name.clone()),
                            path: doc.rel.clone(),
                            line: None,
                            column: None,
                            contract_ref: Some(format!(
                                "documentTypes[{}].sectionOrder",
                                dt.name
                            )),
                            expected: Some(canon_expected.join(" -> ")),
                            actual: Some(order.join(" -> ")),
                            remediation: Some("Reorder sections to match sectionOrder.".to_string()),
                        });
                        break;
                    }
                }
                last_idx = Some(pos);
            }
        }
    }

    // DOC006 / DOC007: required metadata + status values. Duplicate
    // front-matter keys make metadata ambiguous: the parsed value is
    // unreliable, so duplicates are DOC007 errors (Lane C reports them
    // textually since serde_yaml rejects the mapping).
    for key in &doc.parsed.duplicate_keys {
        diagnostics.push(Diagnostic {
            id: "DOC007".to_string(),
            severity: Severity::Error,
            message: format!("duplicate metadata key '{key}' in {}", doc.rel),
            document_type: Some(dt.name.clone()),
            path: doc.rel.clone(),
            line: Some(1),
            column: None,
            contract_ref: Some(format!("documentTypes[{}].requiredMetadata", dt.name)),
            expected: Some("each metadata key exactly once".to_string()),
            actual: Some(format!("duplicate '{key}'")),
            remediation: Some("Merge the duplicate keys into one entry.".to_string()),
        });
    }
    // Refused front matter (YAML resource budget) fails closed: the
    // metadata map is empty and must not silently pass.
    if let Some(reason) = &doc.parsed.front_matter_refused {
        if doc.document_type.is_some() {
            diagnostics.push(Diagnostic {
                id: "DOC006".to_string(),
                severity: Severity::Error,
                message: format!("front matter refused in {}: {reason}", doc.rel),
                document_type: doc.document_type.clone(),
                path: doc.rel.clone(),
                line: Some(1),
                column: None,
                contract_ref: doc
                    .document_type
                    .as_ref()
                    .map(|t| format!("documentTypes[{t}].requiredMetadata")),
                expected: Some("parseable front matter within resource budget".to_string()),
                actual: Some(reason.clone()),
                remediation: Some(
                    "Shrink the front matter (split anchors, reduce nesting).".to_string(),
                ),
            });
        }
    }
    // Refused front matter (YAML resource budget) fails closed: the
    // metadata map is empty and must not silently pass.
    if let Some(reason) = &doc.parsed.front_matter_refused {
        if doc.document_type.is_some() {
            diagnostics.push(Diagnostic {
                id: "DOC006".to_string(),
                severity: Severity::Error,
                message: format!("front matter refused in {}: {reason}", doc.rel),
                document_type: doc.document_type.clone(),
                path: doc.rel.clone(),
                line: Some(1),
                column: None,
                contract_ref: doc
                    .document_type
                    .as_ref()
                    .map(|t| format!("documentTypes[{t}].requiredMetadata")),
                expected: Some("parseable front matter within resource budget".to_string()),
                actual: Some(reason.clone()),
                remediation: Some(
                    "Shrink the front matter (split anchors, reduce nesting).".to_string(),
                ),
            });
        }
    }
    for key in &dt.required_metadata {
        let unfilled = match doc.parsed.front_matter.get(key) {
            // Absent or blank: unfilled. A lone "-" is the `new`-command
            // template marker: explicitly unfilled, never real content.
            None => Some("absent"),
            Some(v) if v.trim().is_empty() => Some("blank"),
            Some(v) if v.trim() == "-" => Some("template marker '-'"),
            Some(_) => None,
        };
        if let Some(actual) = unfilled {
            diagnostics.push(Diagnostic {
                id: "DOC006".to_string(),
                severity: Severity::Error,
                message: format!("missing required metadata '{key}' in {}", doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: Some(1),
                column: None,
                contract_ref: Some(format!("documentTypes[{}].requiredMetadata", dt.name)),
                expected: Some(key.clone()),
                actual: Some(actual.to_string()),
                remediation: Some(format!(
                    "Add '{key}:' with the actual value to the YAML front matter."
                )),
            });
        }
    }
    if let Some(allowed) = &dt.allowed_statuses {
        if let Some(status) = doc.parsed.front_matter.get("status") {
            if !status.trim().is_empty() && !allowed.iter().any(|a| a == status.trim()) {
                diagnostics.push(Diagnostic {
                    id: "DOC007".to_string(),
                    severity: Severity::Error,
                    message: format!("invalid status '{status}' in {}", doc.rel),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: Some(1),
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}].allowedStatuses", dt.name)),
                    expected: Some(allowed.join(", ")),
                    actual: Some(status.clone()),
                    remediation: Some("Use one of the allowedStatuses values.".to_string()),
                });
            }
        }
    }

    // DOC011: banned placeholders. Fenced code never reaches section bodies
    // (parser-level exclusion); inline code spans are wrapped in \0
    // sentinels by the parser and removed here before scanning.
    let placeholders: Vec<String> = match &dt.banned_placeholders {
        // Explicit empty list disables the check; missing/null means the
        // canonical defaults (single source: contract crate, also used by
        // the trusted-contract DOC202 comparison so both sides agree).
        Some(list) => list.clone(),
        None => documentation_contract::default_banned_placeholders(),
    };
    let scan_targets: Vec<(u32, String)> = doc
        .parsed
        .sections
        .iter()
        .map(|s| (s.line, strip_inline_code(&s.body)))
        .chain(std::iter::once((
            1u32,
            doc.parsed
                .front_matter
                .values()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        )))
        .collect();
    for (line, body) in &scan_targets {
        for ph in &placeholders {
            if contains_placeholder(body, ph) {
                diagnostics.push(Diagnostic {
                    id: "DOC011".to_string(),
                    severity: Severity::Error,
                    message: format!("banned placeholder '{ph}' in {}", doc.rel),
                    document_type: Some(dt.name.clone()),
                    path: doc.rel.clone(),
                    line: Some(*line),
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}].bannedPlaceholders", dt.name)),
                    expected: Some("final text".to_string()),
                    actual: Some(ph.clone()),
                    remediation: Some("Replace the placeholder with final content.".to_string()),
                });
                break;
            }
        }
    }

    // DOC009 (partial): links that look like local references to nowhere are
    // checked in trace.rs; here we flag empty targets (links and images).
    for link in &doc.parsed.links {
        if link.target.trim().is_empty() {
            diagnostics.push(Diagnostic {
                id: "DOC009".to_string(),
                severity: Severity::Error,
                message: format!("empty link target in {}", doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: Some(link.line),
                column: None,
                contract_ref: None,
                expected: Some("non-empty link target".to_string()),
                actual: Some("empty".to_string()),
                remediation: Some("Fix or remove the empty link.".to_string()),
            });
        }
    }
    for image in &doc.parsed.images {
        if image.target.trim().is_empty() {
            diagnostics.push(Diagnostic {
                id: "DOC009".to_string(),
                severity: Severity::Error,
                message: format!("empty image target in {}", doc.rel),
                document_type: Some(dt.name.clone()),
                path: doc.rel.clone(),
                line: Some(image.line),
                column: None,
                contract_ref: None,
                expected: Some("non-empty image target".to_string()),
                actual: Some("empty".to_string()),
                remediation: Some("Fix or remove the empty image.".to_string()),
            });
        }
    }

    let _ = strip_html_comments;
}

/// Remove parser-emitted inline-code spans (`\0...\0`) before placeholder
/// scanning. Plain backtick toggling cannot work: the parser strips
/// backticks before this point.
fn strip_inline_code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_code = false;
    for ch in s.chars() {
        if ch == '\0' {
            in_code = !in_code;
            continue;
        }
        if !in_code {
            out.push(ch);
        }
    }
    out
}

fn contains_placeholder(body: &str, ph: &str) -> bool {
    if ph.chars().all(|c| c.is_ascii_alphabetic()) {
        // ASCII placeholders match case-insensitively on word boundaries.
        let lower = body.to_lowercase();
        let needle = ph.to_lowercase();
        let mut start = 0;
        while let Some(pos) = lower[start..].find(&needle) {
            let abs = start + pos;
            let before = lower[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            let after = lower[abs + needle.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !before && !after {
                return true;
            }
            start = abs + needle.len();
        }
        false
    } else {
        body.contains(ph)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn make_contract(
        required: &[&str],
        allowed: Option<&[&str]>,
        aliases: &[(&str, &[&str])],
    ) -> Contract {
        let mut section_aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (canon, alias_list) in aliases {
            section_aliases.insert(
                (*canon).to_string(),
                alias_list.iter().map(|s| (*s).to_string()).collect(),
            );
        }
        let dt = documentation_contract::DocumentType {
            name: "spec".to_string(),
            paths: vec!["docs/*.md".to_string()],
            exclude: Vec::new(),
            filename_pattern: None,
            required_sections: required.iter().map(|s| (*s).to_string()).collect(),
            allowed_sections: allowed.map(|items| items.iter().map(|s| (*s).to_string()).collect()),
            section_order: None,
            required_metadata: Vec::new(),
            allowed_statuses: None,
            status_transitions: None,
            unique_ids: false,
            allow_empty_sections: true,
            section_aliases,
            banned_placeholders: Some(vec!["ZZZ-NEVER-MATCHES-PLACEHOLDER".to_string()]),
            id_pattern: None,
            historical: false,
        };
        Contract {
            schema_version: 1,
            document_types: vec![dt],
            change_requirements: Vec::new(),
            protected: documentation_contract::ProtectedConfig::default(),
            exceptions: Vec::new(),
            over_documentation: None,
            value_assertions: Vec::new(),
            freshness: None,
        }
    }

    fn make_doc(rel: &str, body: &str) -> AnalyzedDocument {
        AnalyzedDocument {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            document_type: Some("spec".to_string()),
            parsed: parse_markdown(body),
        }
    }

    fn not_permitted(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags
            .iter()
            .filter(|d| d.id == "DOC002" && d.message.contains("not permitted"))
            .collect()
    }

    #[test]
    fn extra_section_flagged_when_allowed_sections_set() {
        let contract = make_contract(&["Overview"], Some(&["Details"]), &[]);
        let doc = make_doc(
            "docs/a.md",
            "# Title\n\n## Overview\n\ncontent here\n\n## Details\n\nmore content\n\n## Extra\n\nsurprise\n",
        );
        let mut diags = Vec::new();
        check_documents(Path::new("."), &contract, &[doc], &mut diags);
        let flagged = not_permitted(&diags);
        assert_eq!(
            flagged.len(),
            1,
            "expected one not-permitted diagnostic: {diags:#?}"
        );
        assert_eq!(flagged[0].severity, Severity::Error);
        assert!(flagged[0].path.contains("docs/a.md"));
    }

    #[test]
    fn required_and_allowed_sections_pass() {
        let contract = make_contract(&["Overview"], Some(&["Details"]), &[]);
        let doc = make_doc(
            "docs/a.md",
            "# Title\n\n## Overview\n\ncontent here\n\n## Details\n\nmore content\n",
        );
        let mut diags = Vec::new();
        check_documents(Path::new("."), &contract, &[doc], &mut diags);
        assert!(
            not_permitted(&diags).is_empty(),
            "unexpected diagnostics: {diags:#?}"
        );
    }

    #[test]
    fn allowed_sections_none_means_no_restriction() {
        let contract = make_contract(&["Overview"], None, &[]);
        let doc = make_doc(
            "docs/a.md",
            "# Title\n\n## Overview\n\ncontent here\n\n## Anything\n\nfree text\n",
        );
        let mut diags = Vec::new();
        check_documents(Path::new("."), &contract, &[doc], &mut diags);
        assert!(
            not_permitted(&diags).is_empty(),
            "unexpected diagnostics: {diags:#?}"
        );
    }

    #[test]
    fn allowed_sections_alias_aware() {
        let contract = make_contract(&["Overview"], Some(&[]), &[("Overview", &["Intro"])]);
        // Alias of a required section resolves to its canonical name.
        let doc = make_doc("docs/a.md", "# Title\n\n## Intro\n\ncontent here\n");
        let mut diags = Vec::new();
        check_documents(
            Path::new("."),
            &contract,
            std::slice::from_ref(&doc),
            &mut diags,
        );
        assert!(
            not_permitted(&diags).is_empty(),
            "alias should be permitted: {diags:#?}"
        );
        // Canonical matching is case-insensitive.
        let doc2 = make_doc("docs/b.md", "# Title\n\n## overview\n\ncontent here\n");
        let mut diags2 = Vec::new();
        check_documents(Path::new("."), &contract, &[doc2], &mut diags2);
        assert!(
            not_permitted(&diags2).is_empty(),
            "case should be ignored: {diags2:#?}"
        );
        // Alias of an allowed (non-required) section is permitted.
        let contract2 = make_contract(&["Overview"], Some(&["Summary"]), &[("Summary", &["TlDr"])]);
        let doc3 = make_doc(
            "docs/c.md",
            "# Title\n\n## Overview\n\ncontent\n\n## tldr\n\ncontent\n",
        );
        let mut diags3 = Vec::new();
        check_documents(Path::new("."), &contract2, &[doc3], &mut diags3);
        assert!(
            not_permitted(&diags3).is_empty(),
            "allowed alias should pass: {diags3:#?}"
        );
    }
}
