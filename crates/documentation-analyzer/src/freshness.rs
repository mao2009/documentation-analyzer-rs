//! Freshness checks: structured value assertions (DOC302, ADR 0006) and
//! orphan-document reachability (DOC303, ADR 0007).
//!
//! Both passes are opt-in and default to off: an absent or empty
//! `valueAssertions` disables DOC302, and `freshness.orphanDocuments`
//! disabled (or `freshness` absent) disables DOC303. Image existence is
//! enforced by Lane B in `trace.rs` behind the `checkImages` gate there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use documentation_contract::{Contract, ValueAssertion};

use crate::discovery;
use crate::{AnalyzedDocument, Diagnostic, Severity};

/// Evaluate every `valueAssertions` entry (DOC302, ADR 0006).
///
/// For each assertion the structured source is loaded, the pointer must
/// resolve to a single scalar, and every regex capture in every in-scope
/// section body must equal the canonical source rendering byte-exactly.
/// Source failures (missing file, bad pointer, non-scalar, multi-document
/// YAML) are fail-closed source-level diagnostics, never silent passes.
pub fn check_value_assertions(
    root: &Path,
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    if contract.value_assertions.is_empty() {
        return;
    }
    let historical = historical_types(contract);
    for assertion in &contract.value_assertions {
        check_one_assertion(root, assertion, &historical, documents, diagnostics);
    }
}

/// Evaluate orphan-document reachability (DOC303, ADR 0007).
///
/// When `freshness.orphanDocuments.enabled`, any classified document that
/// is not reachable from an entry point (transitively, following resolved
/// local doc-to-doc links) is reported. Entry points themselves, excluded
/// paths (never classified), and `historical: true` types are exempt.
pub fn check(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(freshness) = &contract.freshness else {
        return;
    };
    if !freshness.orphan_documents.enabled {
        return;
    }
    let entry_points: BTreeSet<&str> = freshness
        .orphan_documents
        .entry_points
        .iter()
        .map(String::as_str)
        .collect();
    let historical = historical_types(contract);
    let classified: BTreeSet<&str> = documents
        .iter()
        .filter(|d| d.document_type.is_some())
        .map(|d| d.rel.as_str())
        .collect();

    // Adjacency over every analyzed document (entry points may be
    // unclassified), with edges only to classified documents. Anchors,
    // queries, external URLs, and escapes never become edges (the same
    // resolution DOC009 enforces); self-links do not rescue.
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for doc in documents {
        let mut targets: Vec<&str> = Vec::new();
        for link in &doc.parsed.links {
            if let Some(target) = resolve_doc_edge(&doc.rel, &link.target, &classified) {
                if target != doc.rel.as_str() && !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
        adjacency.insert(doc.rel.as_str(), targets);
    }

    // Reachability from the entry points is transitive; the roots
    // themselves count as reachable and are never flagged.
    let mut reachable: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = entry_points.iter().copied().collect();
    while let Some(node) = stack.pop() {
        if !reachable.insert(node) {
            continue;
        }
        if let Some(next) = adjacency.get(node) {
            stack.extend(next.iter().copied());
        }
    }

    for doc in documents {
        let Some(doc_type) = doc.document_type.as_deref() else {
            continue;
        };
        if historical.contains(doc_type) {
            continue;
        }
        if entry_points.contains(doc.rel.as_str()) {
            continue;
        }
        if reachable.contains(doc.rel.as_str()) {
            continue;
        }
        diagnostics.push(Diagnostic {
            id: "DOC303".to_string(),
            severity: Severity::Error,
            message: format!(
                "orphan document '{}': unreachable from entry points",
                doc.rel
            ),
            document_type: Some(doc_type.to_string()),
            path: doc.rel.clone(),
            line: None,
            column: None,
            contract_ref: Some("freshness.orphanDocuments".to_string()),
            expected: Some(format!(
                "reachable from entryPoints [{}]",
                freshness.orphan_documents.entry_points.join(", ")
            )),
            actual: Some("unlinked".to_string()),
            remediation: Some(
                "Link the document from an entry-point-reachable page, or add a root to freshness.orphanDocuments.entryPoints."
                    .to_string(),
            ),
        });
    }
}

/// Names of `documentType`s carrying `historical: true` (ADR 0006): archive
/// records that stay well-formed but are exempt from value assertions and
/// the orphan check.
fn historical_types(contract: &Contract) -> BTreeSet<&str> {
    contract
        .document_types
        .iter()
        .filter(|d| d.historical)
        .map(|d| d.name.as_str())
        .collect()
}

fn check_one_assertion(
    root: &Path,
    assertion: &ValueAssertion,
    historical: &BTreeSet<&str>,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let contract_ref = format!("valueAssertions[{}]", assertion.id);
    // The only MVP match kind is "every" (load-validated); anything else
    // is fail-closed here in case the contract bypassed validation.
    if assertion.claim.match_ != "every" {
        push_source_error(
            assertion,
            &format!("unsupported claim.match '{}'", assertion.claim.match_),
            &contract_ref,
            diagnostics,
        );
        return;
    }
    let pattern = match regex::Regex::new(&assertion.claim.pattern) {
        Ok(re) => re,
        Err(e) => {
            push_source_error(
                assertion,
                &format!("invalid claim.pattern ({e})"),
                &contract_ref,
                diagnostics,
            );
            return;
        }
    };
    if pattern.captures_len() != 2 {
        push_source_error(
            assertion,
            "claim.pattern must contain exactly one capture group",
            &contract_ref,
            diagnostics,
        );
        return;
    }
    let source_value = match load_source_value(
        root,
        &assertion.source.file,
        assertion.source.format.as_deref(),
    ) {
        Ok(value) => value,
        Err(detail) => {
            push_source_error(assertion, &detail, &contract_ref, diagnostics);
            return;
        }
    };
    if assertion.source.pointer.is_empty() || !assertion.source.pointer.starts_with('/') {
        push_source_error(
            assertion,
            "invalid source.pointer (must be a non-empty JSON pointer)",
            &contract_ref,
            diagnostics,
        );
        return;
    }
    let target = match source_value.pointer(&assertion.source.pointer) {
        Some(value) => value,
        None => {
            push_source_error(
                assertion,
                "unresolvable pointer",
                &contract_ref,
                diagnostics,
            );
            return;
        }
    };
    let canonical = match canonical_scalar(target) {
        Some(rendered) => rendered,
        None => {
            push_source_error(
                assertion,
                "non-scalar value (must resolve to a single string, number, or boolean)",
                &contract_ref,
                diagnostics,
            );
            return;
        }
    };
    for doc in documents {
        if doc.document_type.as_deref() != Some(assertion.claim.document_type.as_str()) {
            continue;
        }
        if historical.contains(doc.document_type.as_deref().unwrap_or_default()) {
            continue;
        }
        // Section bodies plus the pre-first-heading preamble (parser
        // keeps it instead of discarding; claims in lead paragraphs must
        // not be invisible). Preamble matches report no line.
        let mut bodies: Vec<(String, Option<u32>)> = doc
            .parsed
            .sections
            .iter()
            .map(|section| (section.body.clone(), Some(section.line)))
            .collect();
        if !doc.parsed.preamble.trim().is_empty() {
            bodies.push((doc.parsed.preamble.clone(), None));
        }
        for (body, line) in &bodies {
            // Fenced code never reaches section bodies (parser-level
            // exclusion); inline code spans are stripped locally below.
            let clean = strip_inline_code_spans(body);
            for captures in pattern.captures_iter(&clean) {
                let Some(claimed) = captures.get(1).map(|m| m.as_str()) else {
                    continue;
                };
                if claimed != canonical {
                    let location = match line {
                        Some(l) => format!("{}:{l}", doc.rel),
                        None => format!("{} (preamble)", doc.rel),
                    };
                    diagnostics.push(Diagnostic {
                        id: "DOC302".to_string(),
                        severity: Severity::Error,
                        message: format!(
                            "value mismatch ({}) in {location}: expected '{canonical}' from {}#{}, found '{claimed}'",
                            assertion.id,
                            assertion.source.file,
                            assertion.source.pointer,
                        ),
                        document_type: Some(assertion.claim.document_type.clone()),
                        path: doc.rel.clone(),
                        line: *line,
                        column: None,
                        contract_ref: Some(contract_ref.clone()),
                        expected: Some(canonical.clone()),
                        actual: Some(claimed.to_string()),
                        remediation: Some(
                            "Fix the document claim or update the structured source.".to_string(),
                        ),
                    });
                }
            }
        }
    }
}

/// Source-level DOC302: the source file, pointer, or scalar precondition
/// failed, so no claim comparison is possible. Fail-closed: an error on
/// the `source.file` path with no line, never a silent pass.
fn push_source_error(
    assertion: &ValueAssertion,
    detail: &str,
    contract_ref: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    diagnostics.push(Diagnostic {
        id: "DOC302".to_string(),
        severity: Severity::Error,
        message: format!(
            "value assertion ({}) source failure: {detail} ({}#{})",
            assertion.id, assertion.source.file, assertion.source.pointer,
        ),
        document_type: Some(assertion.claim.document_type.clone()),
        path: assertion.source.file.clone(),
        line: None,
        column: None,
        contract_ref: Some(contract_ref.to_string()),
        expected: Some(format!(
            "readable scalar at {}#{}",
            assertion.source.file, assertion.source.pointer
        )),
        actual: Some(detail.to_string()),
        remediation: Some("Fix the document claim or update the structured source.".to_string()),
    });
}

/// Canonical rendering of a source scalar for byte-exact comparison
/// (ADR 0006): strings as-is, integers in shortest decimal form, floats
/// in shortest round-trip form, booleans as `true`/`false`. Anything else
/// (`null`, arrays, objects) is not a comparable scalar.
fn canonical_scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(flag) => Some(flag.to_string()),
        // `serde_json::Number` displays integers via itoa and floats via
        // ryu: shortest decimal / shortest round-trip, exactly canonical.
        serde_json::Value::Number(number) => Some(number.to_string()),
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => None,
    }
}

/// Lexical Windows drive/prefix probe that runs on every platform:
/// `Path::is_absolute` and `Component::Prefix` only fire on Windows, so
/// `C:/...`, drive-relative `C:...`, and UNC/device `\\...` inputs would
/// otherwise look like relative paths on Unix. Fail-closed: any match is
/// an unsafe source path, never a read attempt.
fn has_windows_drive_or_prefix(file: &str) -> bool {
    let bytes = file.as_bytes();
    // Drive letter: `C:/...`, `C:\...`, or drive-relative `C:foo`.
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    // A drive prefix can also hide in a later segment (`x/C:...`), which
    // the OS would resolve against a drive-relative base on Windows.
    for part in file.split('/') {
        let part = part.as_bytes();
        if part.len() >= 2 && part[0].is_ascii_alphabetic() && part[1] == b':' {
            return true;
        }
    }
    // UNC / device-namespace prefix (`\\server\...`, `\\?\...`).
    if file.starts_with("\\\\") {
        return true;
    }
    // Native prefix check for real Windows builds (never fires on Unix;
    // the lexical probes above cover every platform).
    if Path::new(file)
        .components()
        .any(|c| matches!(c, std::path::Component::Prefix(_)))
    {
        return true;
    }
    false
}

/// Join `file` onto `root` lexically and refuse every trust escape:
/// absolute/Windows-prefixed paths, `..` escapes, and a symlink at ANY
/// ancestor from `root` (exclusive) to the file (inclusive).
/// `discovery::read_document_text` only checks the final component, so a
/// symlinked parent directory would otherwise smuggle outside content in
/// while the terminal check stays silent. Fail-closed DOC302 detail.
fn resolve_source_within_root(root: &Path, file: &str) -> Result<std::path::PathBuf, String> {
    // Literal-path guard (the loader enforces the same; fail closed here
    // in case the contract bypassed validation).
    if file.trim().is_empty()
        || file.contains("..")
        || file.starts_with('/')
        || file.starts_with('\\')
        || Path::new(file).is_absolute()
        || has_windows_drive_or_prefix(file)
    {
        return Err("unsafe source path".to_string());
    }
    if file.chars().any(|ch| matches!(ch, '*' | '?' | '[' | '{')) {
        return Err("source.file must be a literal path, not a glob".to_string());
    }
    // Lexical normalization: skip empty (duplicate `/`) and `.`
    // segments; `..` cannot appear (rejected above, substring and
    // component alike) so the join can never escape `root`.
    let mut parts: Vec<&str> = Vec::new();
    for part in file.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("unsafe source path".to_string());
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err("unsafe source path".to_string());
    }
    // Ancestry walk: every prefix from `root` (exclusive) to the file
    // (inclusive) must not be a symlink. `symlink_metadata` never follows
    // the final component, so this catches smuggled parent directories
    // as well as terminal links (which the reader below double-checks).
    // Fixed detail string: no names, no bytes, no secret leakage.
    let mut candidate = root.to_path_buf();
    for part in &parts {
        candidate = candidate.join(part);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("refused to follow symlink in source path".to_string());
            }
            _ => {}
        }
    }
    Ok(candidate)
}

/// Load a structured source file and return it as JSON. The path is
/// first resolved lexically inside `root` (escape refusal plus a symlink
/// check on every ancestor, fail-closed); reads then go through the
/// discovery guards (capped read, binary probe, UTF-8). Format is
/// explicit or inferred from the extension (`.json`, `.yaml`/`.yml`).
/// Multi-document YAML is rejected.
fn load_source_value(
    root: &Path,
    file: &str,
    format: Option<&str>,
) -> Result<serde_json::Value, String> {
    // Ancestry-checked join: lexical normalization, escape refusal,
    // and a symlink check on every ancestor (fail-closed above).
    let candidate = resolve_source_within_root(root, file)?;
    let selected = match format {
        Some("json") => "json",
        Some("yaml") => "yaml",
        Some(other) => return Err(format!("invalid source.format '{other}'")),
        None => match infer_source_format(file) {
            Some(inferred) => inferred,
            None => {
                return Err("unknown extension and no explicit source.format".to_string());
            }
        },
    };
    let text = match discovery::read_document_text(&candidate) {
        discovery::DocumentReadOutcome::Text(text) => text,
        discovery::DocumentReadOutcome::Io(e) => {
            return Err(format!("missing source file ({e})"));
        }
        discovery::DocumentReadOutcome::NotText { reason } => {
            return Err(format!("source file is not text ({reason})"));
        }
        discovery::DocumentReadOutcome::TooLarge { .. } => {
            return Err("source file exceeds size guard".to_string());
        }
    };
    if selected == "json" {
        return serde_json::from_str(&text).map_err(|e| format!("invalid JSON source ({e})"));
    }
    // YAML is alias/nesting-unbounded in this parser: pre-scan the raw text
    // so a crafted value source cannot buy seconds and hundreds of MB
    // inside the document size cap (D-3, Issue #11).
    if let Some(reason) = crate::markdown::yaml_budget_exceeded(&text) {
        return Err(format!("yaml source refused ({reason})"));
    }
    // YAML: exactly one document; a second stream entry is a source-level
    // failure, not a first-document-wins silent pass.
    let mut stream = serde_yaml::Deserializer::from_str(&text);
    let Some(document) = stream.next() else {
        return Err("empty YAML source".to_string());
    };
    let yaml: serde_yaml::Value = serde_yaml::Value::deserialize(document)
        .map_err(|e| format!("invalid YAML source ({e})"))?;
    if stream.next().is_some() {
        return Err("multi-document YAML source".to_string());
    }
    serde_json::to_value(&yaml).map_err(|e| format!("unsupported YAML value ({e})"))
}

/// Format inferred from the source extension (mirrors the loader:
/// `.json` to JSON, `.yaml`/`.yml` to YAML, anything else unknown).
fn infer_source_format(file: &str) -> Option<&'static str> {
    let ext = Path::new(file).extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "json" => Some("json"),
        "yaml" | "yml" => Some("yaml"),
        _ => None,
    }
}

/// Remove parser-emitted inline-code spans (`\0...\0`) from a section
/// body before claim scanning. Fenced code never reaches section bodies.
/// A local copy: `rules.rs` owns its own private twin and Lane D must
/// not touch that file.
fn strip_inline_code_spans(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut keep = true;
    for part in body.split('\0') {
        if keep {
            out.push_str(part);
        }
        keep = !keep;
    }
    out
}

/// Resolve a raw link target to the relative path of a classified
/// document, mirroring the DOC009 skip rules (external URLs, URI
/// schemes, pure anchors, empty file parts, and repository escapes never
/// resolve). Returns `None` when the target is not a local reference to
/// a classified document, so it can never form a graph edge.
fn resolve_doc_edge<'a>(
    source_rel: &str,
    target: &str,
    classified: &BTreeSet<&'a str>,
) -> Option<&'a str> {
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
    if link_scheme(target).is_some() {
        return None;
    }
    if target.starts_with('#') {
        return None;
    }
    let file_part = target
        .split_once('#')
        .map(|(file, _)| file)
        .unwrap_or(target);
    let file_part = file_part.split('?').next().unwrap_or("");
    if file_part.is_empty() {
        return None;
    }
    let base = Path::new(source_rel)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let normalized = lexical_normalize(&base.join(file_part));
    if normalized.starts_with("..") || Path::new(&normalized).is_absolute() {
        return None;
    }
    classified.get(normalized.as_str()).copied()
}

/// URI-scheme probe mirroring `trace.rs`: query (`?...`) and fragment
/// (`#...`) suffixes are ignored, bare relative paths have no scheme.
/// Minimal local copy; `trace.rs` owns the original.
fn link_scheme(target: &str) -> Option<String> {
    let end = target
        .find(['?', '#'])
        .map_or(target.len(), |i| i.min(target.len()));
    let head = &target[..end];
    let (scheme, _) = head.split_once(':')?;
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

/// Lexical `.`/`..` normalization mirroring `trace.rs` (no filesystem
/// access, no symlink following). Minimal local copy.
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

// `serde_yaml::Value::deserialize` needs the trait in scope.
use serde::Deserialize as _;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;
    use std::path::PathBuf;

    fn contract_with(json: serde_json::Value) -> Contract {
        serde_json::from_value(json).expect("test contract must deserialize")
    }

    fn base_contract(extra: serde_json::Value) -> Contract {
        let mut base = serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{ "name": "api", "paths": ["docs/api/*.md"] }],
        });
        for (k, v) in extra.as_object().expect("extra must be an object") {
            base[k] = v.clone();
        }
        contract_with(base)
    }

    fn assertion(id: &str, file: &str, pointer: &str, pattern: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "source": { "file": file, "pointer": pointer },
            "claim": { "documentType": "api", "pattern": pattern },
        })
    }

    fn classified_doc(rel: &str, doc_type: Option<&str>, body: &str) -> AnalyzedDocument {
        AnalyzedDocument {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            document_type: doc_type.map(str::to_string),
            parsed: parse_markdown(body),
        }
    }

    fn doc302(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags.iter().filter(|d| d.id == "DOC302").collect()
    }

    fn doc303(diags: &[Diagnostic]) -> Vec<&Diagnostic> {
        diags.iter().filter(|d| d.id == "DOC303").collect()
    }

    fn write_source(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir source parent");
        std::fs::write(&path, content).expect("write source");
    }

    const VERSION_PATTERN: &str = "API version:\\s*([0-9]+\\.[0-9]+\\.[0-9]+)";

    #[test]
    fn matching_claim_passes_silently() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.4.1\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert!(
            doc302(&diags).is_empty(),
            "matching claim must pass: {diags:#?}"
        );
    }

    #[test]
    fn mismatching_claim_is_doc302_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.3.0\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "one mismatch: {diags:#?}");
        let d = found[0];
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(d.path, "docs/api/version.md");
        assert!(d.line.is_some());
        assert_eq!(d.document_type.as_deref(), Some("api"));
        assert_eq!(d.expected.as_deref(), Some("0.4.1"));
        assert_eq!(d.actual.as_deref(), Some("0.3.0"));
        assert_eq!(
            d.contract_ref.as_deref(),
            Some("valueAssertions[api-version]")
        );
        assert!(d.message.contains("value mismatch (api-version)"));
        assert!(d.message.contains("expected '0.4.1'"));
        assert!(d.message.contains("found '0.3.0'"));
    }

    #[test]
    fn missing_source_file_is_source_level_doc302() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.4.1\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "missing source: {diags:#?}");
        assert_eq!(found[0].path, "pkg.json");
        assert_eq!(found[0].line, None);
    }

    #[test]
    fn unresolvable_pointer_is_source_level_doc302() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "pkg.json", r#"{"package": {"name": "x"}}"#);
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.4.1\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "pointer miss: {diags:#?}");
        assert_eq!(found[0].path, "pkg.json");
        assert!(found[0].actual.as_deref().unwrap().contains("pointer"));
    }

    #[test]
    fn non_scalar_target_is_source_level_doc302() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": {"major": 0}}}"#,
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.4.1\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "non-scalar: {diags:#?}");
        assert_eq!(found[0].path, "pkg.json");
        assert!(found[0].actual.as_deref().unwrap().contains("non-scalar"));
    }

    #[test]
    fn claims_in_fenced_and_inline_code_are_excluded() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        // Only stale claims, both inside code: fenced block and inline span.
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\n```text\nAPI version: 0.3.0\n```\n\nUse `API version: 0.3.0` literally.\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert!(
            doc302(&diags).is_empty(),
            "code claims must not count: {diags:#?}"
        );
    }

    #[test]
    fn zero_match_documents_pass_silently() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nNo version stated here.\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert!(
            doc302(&diags).is_empty(),
            "zero-match docs pass: {diags:#?}"
        );
    }

    #[test]
    fn historical_type_is_exempt_from_value_assertions() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "pkg.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        let contract = contract_with(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{ "name": "api", "paths": ["docs/api/*.md"], "historical": true }],
            "valueAssertions": [assertion("api-version", "pkg.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.3.0\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert!(
            doc302(&diags).is_empty(),
            "historical docs are exempt: {diags:#?}"
        );
    }

    #[test]
    fn yaml_source_with_inferred_format_matches() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "config/flags.yaml",
            "feature:\n  default_limit: 50\n",
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [{
                "id": "limit",
                "source": { "file": "config/flags.yaml", "pointer": "/feature/default_limit" },
                "claim": { "documentType": "api", "pattern": "limit is ([0-9]+)" },
            }],
        }));
        let doc = classified_doc(
            "docs/api/flags.md",
            Some("api"),
            "# Flags\n\n## Limits\n\nThe limit is 50 per call.\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert!(
            doc302(&diags).is_empty(),
            "yaml source must match: {diags:#?}"
        );
    }

    #[test]
    fn multi_document_yaml_is_source_level_doc302() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "config/flags.yaml",
            "feature:\n  limit: 50\n---\nfeature:\n  limit: 60\n",
        );
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [{
                "id": "limit",
                "source": { "file": "config/flags.yaml", "pointer": "/feature/limit" },
                "claim": { "documentType": "api", "pattern": "limit is ([0-9]+)" },
            }],
        }));
        let doc = classified_doc(
            "docs/api/flags.md",
            Some("api"),
            "# Flags\n\n## Limits\n\nThe limit is 50 per call.\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "multi-doc yaml: {diags:#?}");
        assert_eq!(found[0].path, "config/flags.yaml");
        assert!(found[0]
            .actual
            .as_deref()
            .unwrap()
            .contains("multi-document"));
    }

    #[test]
    fn canonical_rendering_covers_scalars() {
        assert_eq!(
            canonical_scalar(&serde_json::json!("v1")),
            Some("v1".to_string())
        );
        assert_eq!(
            canonical_scalar(&serde_json::json!(2026)),
            Some("2026".to_string())
        );
        assert_eq!(
            canonical_scalar(&serde_json::json!(true)),
            Some("true".to_string())
        );
        assert_eq!(canonical_scalar(&serde_json::json!(null)), None);
        assert_eq!(canonical_scalar(&serde_json::json!({"a": 1})), None);
        assert_eq!(canonical_scalar(&serde_json::json!([1])), None);
    }

    #[test]
    fn byte_exact_comparison_rejects_near_matches() {
        // `v`-prefix and surrounding whitespace are different strings:
        // no trimming, no normalization.
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "pkg.json", r#"{"v": "1.2.3"}"#);
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("v", "pkg.json", "/v", "version ([0-9a-zA-Z.]+)")],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nversion v1.2.3\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        assert_eq!(
            doc302(&diags).len(),
            1,
            "v-prefix must mismatch: {diags:#?}"
        );
    }

    #[test]
    fn orphan_check_off_by_default() {
        let contract = base_contract(serde_json::json!({}));
        let lone = classified_doc("docs/api/lone.md", Some("api"), "# Lone\n");
        let mut diags = Vec::new();
        check(&contract, &[lone], &mut diags);
        assert!(
            doc303(&diags).is_empty(),
            "orphan check is opt-in: {diags:#?}"
        );
    }

    fn orphan_contract(entry_points: &[&str]) -> Contract {
        contract_with(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{ "name": "guide", "paths": ["docs/*.md"] }],
            "freshness": {
                "orphanDocuments": { "enabled": true, "entryPoints": entry_points },
            },
        }))
    }

    #[test]
    fn unreachable_document_is_doc303_error() {
        let contract = orphan_contract(&["README.md"]);
        let readme = classified_doc("README.md", Some("guide"), "# Readme\n");
        let lone = classified_doc("docs/lone.md", Some("guide"), "# Lone\n");
        let mut diags = Vec::new();
        check(&contract, &[readme, lone], &mut diags);
        let found = doc303(&diags);
        assert_eq!(found.len(), 1, "lone doc: {diags:#?}");
        let d = found[0];
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(d.path, "docs/lone.md");
        assert_eq!(d.line, None);
        assert_eq!(d.document_type.as_deref(), Some("guide"));
        assert_eq!(d.contract_ref.as_deref(), Some("freshness.orphanDocuments"));
        assert_eq!(
            d.expected.as_deref(),
            Some("reachable from entryPoints [README.md]")
        );
        assert_eq!(d.actual.as_deref(), Some("unlinked"));
        assert!(d.message.contains("docs/lone.md"));
    }

    #[test]
    fn linked_and_transitively_reachable_documents_pass() {
        let contract = orphan_contract(&["README.md"]);
        let readme = classified_doc(
            "README.md",
            Some("guide"),
            "# Readme\n\nsee [a](docs/a.md)\n",
        );
        let a = classified_doc("docs/a.md", Some("guide"), "# A\n\nsee [b](b.md)\n");
        let b = classified_doc("docs/b.md", Some("guide"), "# B\n");
        let mut diags = Vec::new();
        check(&contract, &[readme, a, b], &mut diags);
        assert!(
            doc303(&diags).is_empty(),
            "transitive reachability: {diags:#?}"
        );
    }

    #[test]
    fn entry_points_are_never_flagged() {
        let contract = orphan_contract(&["README.md", "docs/index.md"]);
        let readme = classified_doc("README.md", Some("guide"), "# Readme\n");
        let index = classified_doc("docs/index.md", Some("guide"), "# Index\n");
        let mut diags = Vec::new();
        check(&contract, &[readme, index], &mut diags);
        assert!(doc303(&diags).is_empty(), "entry points exempt: {diags:#?}");
    }

    #[test]
    fn historical_types_are_exempt_from_orphans() {
        let contract = contract_with(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{ "name": "archive", "paths": ["docs/archive/*.md"], "historical": true }],
            "freshness": {
                "orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] },
            },
        }));
        let readme = classified_doc("README.md", Some("archive"), "# Readme\n");
        let old = classified_doc("docs/archive/old.md", Some("archive"), "# Old\n");
        let mut diags = Vec::new();
        check(&contract, &[readme, old], &mut diags);
        assert!(doc303(&diags).is_empty(), "historical exempt: {diags:#?}");
    }

    #[test]
    fn unclassified_documents_are_out_of_orphan_scope() {
        let contract = orphan_contract(&["README.md"]);
        let readme = classified_doc("README.md", Some("guide"), "# Readme\n");
        let stray = classified_doc("notes/scratch.md", None, "# Scratch\n");
        let mut diags = Vec::new();
        check(&contract, &[readme, stray], &mut diags);
        assert!(
            doc303(&diags).is_empty(),
            "unclassified never flagged: {diags:#?}"
        );
    }

    #[test]
    fn preamble_claims_are_checked() {
        // Claim in the lead paragraph (no sections at all) must flag.
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "meta.json", r#"{"version": "9.9.9"}"#);
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("v", "meta.json", "/version", "version:\\s*([0-9]+\\.[0-9]+\\.[0-9]+)")],
        }));
        let doc = classified_doc("docs/api/v.md", Some("api"), "# API\n\nversion: 1.0.0\n");
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let hits = doc302(&diags);
        assert_eq!(hits.len(), 1, "preamble claim must flag once: {diags:#?}");
        assert!(hits[0].line.is_none(), "preamble matches carry no line");
        assert!(hits[0].message.contains("(preamble)"));
    }

    // VERIFY (Lane B, R2): ancestor symlinks bypass
    // `discovery::read_document_text`, which only checks the FINAL path
    // component. `root/linkdir -> realdir` with `linkdir/data.json` reads
    // as Text today: the hole `load_source_value` must close locally
    // (Lane B owns only `freshness.rs`).
    #[cfg(unix)]
    #[test]
    fn hole_proof_discovery_reads_through_symlinked_ancestor() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "realdir/data.json", r#"{"v": 1}"#);
        symlink(dir.path().join("realdir"), dir.path().join("linkdir")).unwrap();
        match crate::discovery::read_document_text(&dir.path().join("linkdir/data.json")) {
            crate::discovery::DocumentReadOutcome::Text(t) => assert!(t.contains('1')),
            other => panic!("hole proof expects Text through ancestor symlink, got {other:?}"),
        }
    }

    // RED (pre-fix): the structured-source loader must refuse a source
    // reached through a symlinked parent directory. Fails while
    // `load_source_value` delegates to `root.join(file)` unchecked.
    #[cfg(unix)]
    #[test]
    fn parent_dir_symlink_is_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "realdir/data.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        symlink(dir.path().join("realdir"), dir.path().join("linkdir")).unwrap();
        let err = load_source_value(dir.path(), "linkdir/data.json", None)
            .expect_err("ancestor symlink must be refused");
        assert!(err.contains("symlink"), "unexpected detail: {err}");
        // End-to-end: fail-closed DOC302 on the source path, no leak.
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("v", "linkdir/data.json", "/package/version", VERSION_PATTERN)],
        }));
        let doc = classified_doc(
            "docs/api/version.md",
            Some("api"),
            "# Version\n\n## Current\n\nAPI version: 0.4.1\n",
        );
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1, "ancestor symlink: {diags:#?}");
        assert_eq!(found[0].path, "linkdir/data.json");
        assert!(found[0].actual.as_deref().unwrap().contains("symlink"));
    }

    // Terminal symlinks were already refused by the reader; the ancestry
    // walk must preserve that (defense in depth, same fixed detail).
    #[cfg(unix)]
    #[test]
    fn terminal_symlink_is_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "realdir/data.json", r#"{"v": "0.4.1"}"#);
        symlink(
            dir.path().join("realdir/data.json"),
            dir.path().join("evil.json"),
        )
        .unwrap();
        let err = load_source_value(dir.path(), "evil.json", None)
            .expect_err("terminal symlink must be refused");
        assert!(err.contains("symlink"), "unexpected detail: {err}");
    }

    // A symlink nested mid-path is an ancestor of the file too.
    #[cfg(unix)]
    #[test]
    fn mid_path_symlink_is_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "realdir/data.json", r#"{"v": "0.4.1"}"#);
        std::fs::create_dir_all(dir.path().join("wrap")).unwrap();
        symlink(dir.path().join("realdir"), dir.path().join("wrap/mid")).unwrap();
        let err = load_source_value(dir.path(), "wrap/mid/data.json", None)
            .expect_err("mid-path symlink must be refused");
        assert!(err.contains("symlink"), "unexpected detail: {err}");
    }

    // Outside-root escapes stay refused (lexical `..`, nested or bare).
    #[test]
    fn outside_root_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "data.json", r#"{"v": "0.4.1"}"#);
        for bad in ["../data.json", "sub/../../evil.json", "a/../..", ".."] {
            let err = load_source_value(dir.path(), bad, None)
                .expect_err(&format!("escape must be refused: {bad}"));
            assert_eq!(err, "unsafe source path", "unexpected detail: {err}");
        }
    }

    // Missing files, globs, and bad formats keep their distinct details.
    #[test]
    fn missing_glob_and_format_guards_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(dir.path(), "data.json", r#"{"v": "0.4.1"}"#);
        let err = load_source_value(dir.path(), "nope.json", None).expect_err("missing");
        assert!(err.contains("missing"), "unexpected detail: {err}");
        let err = load_source_value(dir.path(), "data*.json", None).expect_err("glob");
        assert!(err.contains("literal path"), "unexpected detail: {err}");
        let err = load_source_value(dir.path(), "data.json", Some("xml")).expect_err("fmt");
        assert!(
            err.contains("invalid source.format"),
            "unexpected detail: {err}"
        );
    }

    // Windows drive/UNC inputs are rejected lexically on EVERY platform
    // (no filesystem access needed: `Path::is_absolute` cannot see them
    // on Unix, so the lexical probe owns the refusal).
    #[test]
    fn windows_style_paths_rejected_everywhere() {
        for bad in [
            "C:/data.json",
            "C:data.json",
            "C:\\data.json",
            "D:rel/path.yaml",
            "x/C:/y.json",
            "\\\\server\\share\\data.json",
        ] {
            assert!(
                has_windows_drive_or_prefix(bad),
                "lexical probe must fire: {bad}"
            );
            let dir = tempfile::tempdir().expect("tempdir");
            let err = load_source_value(dir.path(), bad, None)
                .expect_err(&format!("windows path must be refused: {bad}"));
            assert_eq!(err, "unsafe source path", "unexpected detail: {err}");
        }
        assert!(!has_windows_drive_or_prefix("data.json"));
        assert!(!has_windows_drive_or_prefix("config/flags.yaml"));
        // Single-letter drive-relative (`a:...`) IS a drive prefix.
        assert!(has_windows_drive_or_prefix("a:b.json"));
    }

    // Normal nested in-repo reads keep working (JSON + YAML, `./` and
    // duplicate-`/` spellings normalize to the same file).
    #[test]
    fn nested_normal_reads_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "config/nested/data.json",
            r#"{"package": {"version": "0.4.1"}}"#,
        );
        for spelling in [
            "config/nested/data.json",
            "./config/nested/data.json",
            "config//nested/data.json",
        ] {
            let value = load_source_value(dir.path(), spelling, None)
                .unwrap_or_else(|e| panic!("{spelling}: {e}"));
            assert_eq!(value.pointer("/package/version").unwrap(), "0.4.1");
        }
        write_source(
            dir.path(),
            "config/nested/flags.yaml",
            "feature:\n  on: true\n",
        );
        let value = load_source_value(dir.path(), "config/nested/flags.yaml", None)
            .expect("yaml nested read");
        assert_eq!(value.pointer("/feature/on").unwrap(), true);
    }

    // Size, binary, and UTF-8 guards still fire after the ancestry pass.
    #[test]
    fn size_binary_and_utf8_guards_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Oversized source (>2MiB).
        {
            use std::io::Write as _;
            let path = dir.path().join("big.json");
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(b"{\"v\": \"").unwrap();
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..33 {
                f.write_all(&chunk).unwrap();
            }
            f.write_all(b"\"}").unwrap();
        }
        let err = load_source_value(dir.path(), "big.json", None).expect_err("size");
        assert!(err.contains("size guard"), "unexpected detail: {err}");
        // NUL bytes (valid UTF-8 otherwise) are not text.
        {
            let path = dir.path().join("nul.json");
            std::fs::write(&path, b"{\"v\": \"a\x00b\"}").unwrap();
        }
        let err = load_source_value(dir.path(), "nul.json", None).expect_err("nul");
        assert!(err.contains("not text"), "unexpected detail: {err}");
        // Invalid UTF-8 is not text.
        {
            let path = dir.path().join("bad.json");
            std::fs::write(&path, b"{\"v\": \"\xff\xfe\"}").unwrap();
        }
        let err = load_source_value(dir.path(), "bad.json", None).expect_err("utf8");
        assert!(err.contains("not text"), "unexpected detail: {err}");
    }

    // Refusal details never carry file bytes: a secret readable only
    // through the smuggled path must not appear in the diagnostic.
    #[cfg(unix)]
    #[test]
    fn symlink_refusal_leaks_no_content() {
        use std::os::unix::fs::symlink;
        const SECRET: &str = "s3cr3t-source-bytes-9f27";
        let dir = tempfile::tempdir().expect("tempdir");
        write_source(
            dir.path(),
            "realdir/data.json",
            &format!(r#"{{"token": "{SECRET}"}}"#),
        );
        symlink(dir.path().join("realdir"), dir.path().join("linkdir")).unwrap();
        let err =
            load_source_value(dir.path(), "linkdir/data.json", None).expect_err("must refuse");
        assert!(!err.contains(SECRET), "content leaked: {err}");
        assert!(!err.contains("token"), "content leaked: {err}");
        let contract = base_contract(serde_json::json!({
            "valueAssertions": [assertion("t", "linkdir/data.json", "/token", "token ([a-z]+)")],
        }));
        let doc = classified_doc("docs/api/t.md", Some("api"), "# T\n\n## C\n\ntoken abc\n");
        let mut diags = Vec::new();
        check_value_assertions(dir.path(), &contract, &[doc], &mut diags);
        let found = doc302(&diags);
        assert_eq!(found.len(), 1);
        for field in [
            &found[0].message,
            found[0].expected.as_ref().unwrap(),
            found[0].actual.as_ref().unwrap(),
        ] {
            assert!(!field.contains(SECRET), "content leaked: {field}");
        }
    }
}
