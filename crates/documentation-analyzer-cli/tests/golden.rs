//! Golden determinism test: analyzing the same tree twice yields
//! byte-identical JSON. The tree is two classified documents with one
//! link between them.

use std::path::Path;

const CONTRACT: &str = r#"{
  "schemaVersion": 1,
  "documentTypes": [
    {
      "name": "guide",
      "paths": ["docs/*.md"],
      "requiredMetadata": [],
      "requiredSections": [],
      "uniqueIds": false,
      "allowEmptySections": true,
      "bannedPlaceholders": []
    }
  ],
  "changeRequirements": []
}
"#;

fn write_tree(root: &Path) {
    std::fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    std::fs::write(root.join("documentation.contract.json"), CONTRACT).expect("write contract");
    std::fs::write(
        root.join("docs/a.md"),
        "# Alpha\n\nSee [Beta](b.md) for details.\n",
    )
    .expect("write a.md");
    std::fs::write(root.join("docs/b.md"), "# Beta\n\nStandalone.\n").expect("write b.md");
}

#[test]
fn analyze_is_deterministic() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_tree(dir.path());
    let path = dir.path().join("documentation.contract.json");
    let contract = documentation_contract::load_contract(&path).expect("load contract");
    let options = documentation_analyzer::AnalyzeOptions::default();

    let first =
        documentation_analyzer::analyze(dir.path(), &contract, &options).expect("first analyze");
    let second =
        documentation_analyzer::analyze(dir.path(), &contract, &options).expect("second analyze");

    // Tree shape: two classified documents, one link from a.md to b.md.
    // (The contract file itself is also discovered but stays unclassified.)
    let classified: Vec<_> = first
        .documents
        .iter()
        .filter(|d| d.document_type.is_some())
        .collect();
    assert_eq!(classified.len(), 2);
    assert_eq!(first.documents.len(), second.documents.len());
    let rels: Vec<&str> = classified.iter().map(|d| d.rel.as_str()).collect();
    assert_eq!(rels, vec!["docs/a.md", "docs/b.md"]);
    let from_a: Vec<&str> = classified[0]
        .parsed
        .links
        .iter()
        .map(|l| l.target.as_str())
        .collect();
    assert_eq!(from_a, vec!["b.md"]);

    let first_json = serde_json::to_string_pretty(&first.diagnostics).expect("serialize first");
    let second_json = serde_json::to_string_pretty(&second.diagnostics).expect("serialize second");
    assert_eq!(
        first_json, second_json,
        "analysis JSON must be byte-identical"
    );
}

/// End-to-end: `new` scaffolds a document that passes its own gate (F3).
/// A scaffold containing a banned placeholder would fail DOC011 immediately.
#[test]
fn new_scaffold_passes_own_gate() {
    let bin = env!("CARGO_BIN_EXE_documentation-analyzer");
    let dir = tempfile::tempdir().expect("tempdir");
    let contract = r#"{
      "schemaVersion": 1,
      "documentTypes": [{
        "name": "adr",
        "paths": ["docs/adr/*.md"],
        "requiredMetadata": ["id", "status", "date"],
        "requiredSections": ["Context", "Decision"],
        "allowedStatuses": ["proposed", "accepted"],
        "uniqueIds": true,
        "allowEmptySections": false
      }]
    }"#;
    std::fs::write(dir.path().join("contract.json"), contract).expect("contract");
    let target = dir.path().join("docs/adr/0001-x.md");
    // Explicit date: reproducible scaffold that passes its own gate.
    let st = std::process::Command::new(bin)
        .args([
            "new",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "--date",
            "2026-12-07",
            "adr",
            target.to_str().unwrap(),
        ])
        .status()
        .expect("run new");
    assert!(st.success(), "new must succeed");
    let out = std::process::Command::new(bin)
        .args([
            "check",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "--format",
            "json",
        ])
        .output()
        .expect("run check");
    assert!(
        out.status.success(),
        "scaffold must pass its own gate: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Omitted --date leaves the key out: an honest DOC006, not a fabricated value.
#[test]
fn new_without_date_flags_missing_date() {
    let bin = env!("CARGO_BIN_EXE_documentation-analyzer");
    let dir = tempfile::tempdir().expect("tempdir");
    let contract = r#"{
      "schemaVersion": 1,
      "documentTypes": [{
        "name": "adr",
        "paths": ["docs/adr/*.md"],
        "requiredMetadata": ["id", "status", "date"],
        "requiredSections": ["Context"],
        "uniqueIds": true,
        "allowEmptySections": false
      }]
    }"#;
    std::fs::write(dir.path().join("contract.json"), contract).expect("contract");
    let target = dir.path().join("docs/adr/0001-x.md");
    let st = std::process::Command::new(bin)
        .args([
            "new",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "adr",
            target.to_str().unwrap(),
        ])
        .status()
        .expect("run new");
    assert!(st.success(), "new must succeed without --date");
    let out = std::process::Command::new(bin)
        .args([
            "check",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "--format",
            "json",
        ])
        .output()
        .expect("run check");
    assert!(
        !out.status.success(),
        "missing date must fail the gate (no fabrication)"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("DOC006") && stdout.contains("date"),
        "expected DOC006 for date, got: {stdout}"
    );
}

/// Invalid --date is a usage error (exit 2), never a silent default.
#[test]
fn new_with_bad_date_is_usage_error() {
    let bin = env!("CARGO_BIN_EXE_documentation-analyzer");
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("contract.json"), "{}").expect("contract");
    let target = dir.path().join("docs/adr/0001-x.md");
    let out = std::process::Command::new(bin)
        .args([
            "new",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "--date",
            "tomorrow",
            "adr",
            target.to_str().unwrap(),
        ])
        .output()
        .expect("run new");
    assert_eq!(
        out.status.code(),
        Some(2),
        "bad date must exit 2, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `new` stubs for unknown required keys are YAML-valid quoted "-" markers
/// (bare "-" would poison the whole front-matter mapping).
#[test]
fn new_stub_values_are_yaml_valid() {
    let bin = env!("CARGO_BIN_EXE_documentation-analyzer");
    let dir = tempfile::tempdir().expect("tempdir");
    let contract = r#"{
      "schemaVersion": 1,
      "documentTypes": [{
        "name": "adr",
        "paths": ["docs/adr/*.md"],
        "requiredMetadata": ["id", "custom"],
        "requiredSections": [],
        "uniqueIds": true
      }]
    }"#;
    std::fs::write(dir.path().join("contract.json"), contract).expect("contract");
    let target = dir.path().join("docs/adr/0001-x.md");
    let st = std::process::Command::new(bin)
        .args([
            "new",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "adr",
            target.to_str().unwrap(),
        ])
        .status()
        .expect("run new");
    assert!(st.success(), "new must succeed");
    let text = std::fs::read_to_string(&target).expect("read scaffold");
    assert!(
        text.contains("custom: \"-\""),
        "stub must be quoted YAML, got:\n{text}"
    );
}

/// Impossible calendar dates are usage errors even though the shape matches.
#[test]
fn new_with_impossible_date_is_usage_error() {
    let bin = env!("CARGO_BIN_EXE_documentation-analyzer");
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("contract.json"), "{}").expect("contract");
    let target = dir.path().join("docs/adr/0001-x.md");
    for bad in ["2026-13-01", "2026-02-30", "2023-02-29"] {
        let out = std::process::Command::new(bin)
            .args([
                "new",
                "--root",
                dir.path().to_str().unwrap(),
                "--contract",
                "contract.json",
                "--date",
                bad,
                "adr",
                target.to_str().unwrap(),
            ])
            .output()
            .expect("run new");
        assert_eq!(
            out.status.code(),
            Some(2),
            "date {bad} must exit 2, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!target.exists(), "no file may be created for {bad}");
    }
    // Leap-year February 29 is valid (with a contract that knows adr).
    std::fs::write(
        dir.path().join("contract.json"),
        r#"{"schemaVersion":1,"documentTypes":[{"name":"adr","paths":["docs/adr/*.md"]}]}"#,
    )
    .expect("contract");
    let out = std::process::Command::new(bin)
        .args([
            "new",
            "--root",
            dir.path().to_str().unwrap(),
            "--contract",
            "contract.json",
            "--date",
            "2024-02-29",
            "adr",
            target.to_str().unwrap(),
        ])
        .output()
        .expect("run new");
    assert!(out.status.success(), "leap date must be accepted");
}
