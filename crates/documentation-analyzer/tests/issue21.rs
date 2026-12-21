//! Issue #21 fixtures: cross-document verification/publication state
//! consistency. The corpus lives in `cases.json` (one non-Markdown data file)
//! so adding many fixture documents does not trip the DOC401 added-document
//! budget. Each case has a failing `before/` tree and a passing `after/` tree
//! analyzed under one contract; a diagnostic on an `after` path is a
//! regression, not an acceptable warning.

use std::path::{Path, PathBuf};

use documentation_analyzer::{analyze, AnalyzeOptions};

fn fixture_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .find(|a| {
            let cargo = a.join("Cargo.toml");
            cargo.is_file()
                && std::fs::read_to_string(&cargo).is_ok_and(|t| t.contains("[workspace]"))
        })
        .expect("workspace root")
        .join("tests/fixtures/issue21")
}

/// Materialize the committed corpus into a temporary tree: the trial contract
/// plus every document (Markdown, source JSON) at its original relative path.
fn materialize(root: &Path) -> tempfile::TempDir {
    let corpus_text = std::fs::read_to_string(root.join("cases.json")).expect("cases.json");
    let corpus: serde_json::Value =
        serde_json::from_str(&corpus_text).expect("cases.json must be valid JSON");
    let tree = tempfile::tempdir().expect("temporary fixture tree");
    std::fs::copy(
        root.join("contract.json"),
        tree.path().join("contract.json"),
    )
    .expect("copy trial contract");
    let documents = corpus["documents"]
        .as_array()
        .expect("cases.json documents array");
    assert!(!documents.is_empty(), "fixture corpus must not be empty");
    for document in documents {
        let rel = document["path"].as_str().expect("document path");
        let content = document["content"].as_str().expect("document content");
        let path = tree.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture directory");
        }
        std::fs::write(&path, content).expect("write fixture document");
    }
    tree
}

#[test]
fn state_consistency_cases_fail_before_and_pass_after() {
    let tree = materialize(&fixture_root());
    let contract = documentation_contract::load_contract(&tree.path().join("contract.json"))
        .expect("fixture contract");
    let result = analyze(tree.path(), &contract, &AnalyzeOptions::default()).expect("analysis");

    let expected = [
        ("cr90/before/distributed.md", "DOC302"),
        ("cr96/before/poc.md", "DOC302"),
        ("cr100/before/distributed.md", "DOC302"),
        ("cr113/before/readme.md", "DOC302"),
        ("cr114/before/milestones.md", "DOC304"),
        ("real/cr90/before/changelog.md", "DOC302"),
        ("real/cr96/before/poc-results.md", "DOC302"),
        ("real/cr113/before/distributed.md", "DOC011"),
    ];
    for (path, id) in expected {
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.path == path && d.id == id),
            "expected {id} in {path}, got: {:#?}",
            result.diagnostics
        );
    }

    let after: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.path.contains("/after/"))
        .collect();
    assert!(
        after.is_empty(),
        "after fixtures must pass, got: {after:#?}"
    );
    assert!(!documentation_analyzer::is_pass(&result.diagnostics, false));
}
