//! Adversarial / security negative tests (Lane G).
//!
//! Attack surface under test: symlinks, path traversal, oversized inputs,
//! git flag injection, code-block/comment evasion, placeholder smuggling,
//! CRLF/BOM/Japanese content. All fixtures are built in temp dirs at test
//! time so the committed tree stays clean.

use std::path::Path;

use documentation_analyzer::{is_pass, AnalyzeOptions};
use documentation_contract::Contract;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, content).unwrap();
}

fn contract_json() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{
            "name": "adr",
            "paths": ["docs/adr/*.md"],
            "filenamePattern": "^[0-9]{4}-[a-z0-9-]+\\.md$",
            "requiredMetadata": ["id", "status", "date"],
            "requiredSections": ["Context", "Decision"],
            "allowedStatuses": ["proposed", "accepted"],
            "uniqueIds": true,
            "allowEmptySections": false,
            "sectionAliases": {"Context": ["背景"], "Decision": ["決定事項"]}
        }]
    })
}

fn setup(body_files: &[(&str, &str)]) -> (tempfile::TempDir, Contract) {
    let dir = tempfile::tempdir().unwrap();
    let contract: Contract = serde_json::from_value(contract_json()).unwrap();
    documentation_contract::validate_contract(&contract).unwrap();
    for (rel, content) in body_files {
        write(dir.path(), rel, content);
    }
    (dir, contract)
}

fn good_adr(id: &str) -> String {
    format!(
        "---\nid: {id}\nstatus: proposed\ndate: 2026-12-07\n---\n\n# {id} Title\n\n## Context\n\nSome context.\n\n## Decision\n\nWe decided.\n"
    )
}

#[test]
fn symlink_escape_is_never_followed() {
    let (dir, contract) = setup(&[("docs/adr/0001-real.md", &good_adr("0001"))]);
    // Symlink inside the tree pointing outside must be skipped, not followed.
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hostname", dir.path().join("docs/adr/evil.md")).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        dir.path().join("docs/adr/evil.md"),
    )
    .unwrap();
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    // R9 fail-closed: the in-scope symlink is diagnosed (DOC006 refusal
    // with symlink wording) -- never followed, never parsed as a
    // document, and never a silent pass.
    assert!(!result.documents.iter().any(|d| d.rel.contains("evil")));
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC006"
            && d.severity == documentation_analyzer::Severity::Error
            && d.path == "docs/adr/evil.md"
            && d.message.contains("refused to follow symlink")),
        "expected fail-closed DOC006, got: {:?}",
        result.diagnostics
    );
    assert!(!is_pass(&result.diagnostics, false));
}

#[test]
fn traversal_patterns_are_rejected() {
    let bad = serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "adr", "paths": ["../secret/*.md"]}]
    });
    let contract: Contract = serde_json::from_value(bad).unwrap();
    assert!(documentation_contract::validate_contract(&contract).is_err());
}

#[test]
fn absolute_patterns_are_rejected() {
    let bad = serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "adr", "paths": ["/etc/*.md"]}]
    });
    let contract: Contract = serde_json::from_value(bad).unwrap();
    assert!(documentation_contract::validate_contract(&contract).is_err());
}

#[test]
fn oversized_document_is_doc401_not_crash() {
    let big = format!(
        "{}\n",
        "# Big\n\n## Context\n\n".to_string() + &"x".repeat(3 * 1024 * 1024)
    );
    let (dir, contract) = setup(&[("docs/adr/0001-big.md", &big)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(result.diagnostics.iter().any(|d| d.id == "DOC401"));
    assert!(!is_pass(&result.diagnostics, false));
}

#[test]
fn required_section_only_in_code_block_still_fails() {
    let md = "---\nid: 0001\nstatus: proposed\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\nReal.\n\n```md\n## Decision\n\nFake inside code.\n```\n";
    let (dir, contract) = setup(&[("docs/adr/0001-code-evasion.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC002"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn placeholder_in_fenced_code_is_not_flagged_but_body_is() {
    let md = "---\nid: 0001\nstatus: proposed\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\n```\nTODO in code is fine\n```\n\nReal text.\n\n## Decision\n\nDone.\n";
    let (dir, contract) = setup(&[("docs/adr/0001-code-todo.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        !result.diagnostics.iter().any(|d| d.id == "DOC011"),
        "{:?}",
        result.diagnostics
    );

    let md2 = "---\nid: 0002\nstatus: proposed\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\nTODO finish this.\n\n## Decision\n\nDone.\n";
    let (dir2, contract2) = setup(&[("docs/adr/0002-body-todo.md", md2)]);
    let result2 =
        documentation_analyzer::analyze(dir2.path(), &contract2, &AnalyzeOptions::default())
            .unwrap();
    assert!(result2.diagnostics.iter().any(|d| d.id == "DOC011"));
}

#[test]
fn japanese_alias_headings_satisfy_required_sections() {
    let md = "---\nid: 0001\nstatus: proposed\ndate: 2026-12-07\n---\n\n# タイトル\n\n## 背景\n\n日本語の本文。\n\n## 決定事項\n\n決定内容。\n";
    let (dir, contract) = setup(&[("docs/adr/0001-jp.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        !result.diagnostics.iter().any(|d| d.id == "DOC002"),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn bom_and_crlf_document_passes() {
    let md = "\u{feff}---\r\nid: 0001\r\nstatus: proposed\r\ndate: 2026-12-07\r\n---\r\n\r\n# T\r\n\r\n## Context\r\n\r\nBody.\r\n\r\n## Decision\r\n\r\nDone.\r\n";
    let (dir, contract) = setup(&[("docs/adr/0001-crlf.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        is_pass(&result.diagnostics, false),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn inline_code_placeholder_is_exempt_but_bare_is_flagged() {
    // `TODO` as inline code must not flag (sentinel-wrapped); bare TODO must.
    let md = "---\nid: 0001\nstatus: proposed\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\nUse `TODO` as a literal token.\n\n## Decision\n\nDone.\n";
    let (dir, contract) = setup(&[("docs/adr/0001-inline.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        !result.diagnostics.iter().any(|d| d.id == "DOC011"),
        "inline code must be exempt: {:?}",
        result.diagnostics
    );
}

#[test]
fn unclassified_doc_under_docs_is_doc010_error() {
    let (dir, contract) = setup(&[("docs/stray.md", "# Stray\n\nNo type.\n")]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.id == "DOC010" && d.severity == documentation_analyzer::Severity::Error),
        "expected DOC010 error, got: {:?}",
        result.diagnostics
    );
}

#[test]
fn id_pattern_mismatch_is_doc008() {
    let dir = tempfile::tempdir().unwrap();
    let contract: Contract = serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{
            "name": "adr",
            "paths": ["docs/adr/*.md"],
            "requiredMetadata": ["id"],
            "requiredSections": [],
            "uniqueIds": true,
            "idPattern": "^ADR-[0-9]+$"
        }]
    }))
    .unwrap();
    documentation_contract::validate_contract(&contract).unwrap();
    write(
        dir.path(),
        "docs/adr/0001-x.md",
        "---\nid: 0001\n---\n\n# T\n",
    );
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC008"),
        "expected DOC008 for idPattern mismatch, got: {:?}",
        result.diagnostics
    );
}

#[test]
fn git_flag_injection_base_is_fail_closed() {
    let (dir, contract) = setup(&[("docs/adr/0001-real.md", &good_adr("0001"))]);
    // Looks like a git flag; must be treated as an (unknown) revision, never executed.
    let options = AnalyzeOptions {
        base: Some("--upload-pack=touch /tmp/pwned".to_string()),
        ..Default::default()
    };
    let result = documentation_analyzer::analyze(dir.path(), &contract, &options).unwrap();
    assert!(result.diagnostics.iter().any(|d| d.id == "DOC102"));
    assert!(!Path::new("/tmp/pwned").exists());
}

#[test]
fn malformed_yaml_front_matter_does_not_crash() {
    let md = "---\nid: [unclosed\n\tbad: tab\n---\n\n# T\n\n## Context\n\nBody.\n\n## Decision\n\nDone.\n";
    let (dir, contract) = setup(&[("docs/adr/0001-badyaml.md", md)]);
    let result = documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default());
    // Must not panic; diagnostics (e.g. DOC006 for unparsed id) are acceptable.
    assert!(result.is_ok());
}

#[test]
fn dash_template_marker_is_unfilled_metadata() {
    let md = "---\nid: \"-\"\nstatus: proposed\n---\n\n# T\n\n## Context\n\nBody.\n\n## Decision\n\nDone.\n";
    let (dir, contract) = setup(&[("docs/adr/0001-dash.md", md)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC006"
            && d.actual
                .as_deref()
                .unwrap_or("")
                .contains("template marker")),
        "expected DOC006 template-marker, got: {:?}",
        result.diagnostics
    );
}

#[test]
fn alias_bomb_front_matter_is_doc006_not_hang() {
    let mut fm = String::from("---\nid: 0001\nstatus: proposed\na: &a [0,\n");
    for i in 0..1200 {
        fm.push_str(&format!("k{i}: *a\n"));
    }
    fm.push_str("---\n\n# T\n\n## Context\n\nBody.\n\n## Decision\n\nDone.\n");
    let (dir, contract) = setup(&[("docs/adr/0001-bomb.md", &fm)]);
    let result =
        documentation_analyzer::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.id == "DOC006" && d.message.contains("refused")),
        "expected refused-FM DOC006, got: {:?}",
        result.diagnostics
    );
}
