use std::path::Path;

use documentation_analyzer::{is_pass, AnalyzeOptions};

fn load(rel: &str) -> (std::path::PathBuf, documentation_contract::Contract) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest
        .ancestors()
        .find(|a| {
            let cargo = a.join("Cargo.toml");
            cargo.is_file()
                && std::fs::read_to_string(&cargo).is_ok_and(|t| t.contains("[workspace]"))
        })
        .map(|a| a.to_path_buf())
        .expect("workspace root with [workspace] Cargo.toml");
    let root = workspace_root.join("tests/fixtures").join(rel);
    let contract = documentation_contract::load_contract(&root.join("contract.json"))
        .expect("fixture contract");
    (root, contract)
}

#[test]
fn valid_adr_tree_passes() {
    let (root, contract) = load("valid-adr");
    let result =
        documentation_analyzer::analyze(&root, &contract, &AnalyzeOptions::default()).unwrap();
    assert!(
        result.diagnostics.is_empty(),
        "expected no diagnostics, got: {:#?}",
        result.diagnostics
    );
    assert!(is_pass(&result.diagnostics, false));
}

#[test]
fn invalid_adr_tree_fails_with_expected_ids() {
    let (root, contract) = load("invalid-adr");
    let result =
        documentation_analyzer::analyze(&root, &contract, &AnalyzeOptions::default()).unwrap();
    let ids: Vec<&str> = result.diagnostics.iter().map(|d| d.id.as_str()).collect();
    for expected in ["DOC002", "DOC007", "DOC008", "DOC009", "DOC011"] {
        assert!(
            ids.contains(&expected),
            "expected {expected} in {ids:?} (all: {:#?})",
            result.diagnostics
        );
    }
    assert!(!is_pass(&result.diagnostics, false));
}

#[test]
fn unknown_base_is_fail_closed() {
    let (root, contract) = load("valid-adr");
    let options = AnalyzeOptions {
        base: Some("refs/heads/this-branch-does-not-exist".to_string()),
        ..Default::default()
    };
    let result = documentation_analyzer::analyze(&root, &contract, &options).unwrap();
    assert!(result.diagnostics.iter().any(|d| d.id == "DOC102"));
    assert!(!is_pass(&result.diagnostics, false));
}

/// Hard requirement on the `git` CLI: these tests exercise git-backed change
/// detection (DOC103/DOC104), so a missing `git` binary must FAIL loudly
/// instead of silently passing. Never convert this into an early `return`.
fn require_git() {
    let ok = std::process::Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        ok,
        "git is required for this test but was not found in PATH (`git --version` failed)"
    );
}

fn git(args: &[&str], dir: &std::path::Path) {
    let st = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("run git");
    assert!(st.success(), "git {args:?} failed");
}

#[test]
fn accepted_adr_body_edit_is_doc103() {
    require_git();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let contract_text = r#"{
      "schemaVersion": 1,
      "documentTypes": [{
        "name": "adr",
        "paths": ["docs/adr/*.md"],
        "requiredMetadata": ["id", "status", "date"],
        "requiredSections": ["Context", "Decision"],
        "allowedStatuses": ["proposed", "accepted"],
        "statusTransitions": {"proposed": ["accepted"], "accepted": []},
        "uniqueIds": true
      }]
    }"#;
    std::fs::create_dir_all(root.join("docs/adr")).unwrap();
    std::fs::write(root.join("contract.json"), contract_text).unwrap();
    let adr = "---\nid: 0001\nstatus: accepted\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\nC.\n\n## Decision\n\nOriginal decision.\n";
    std::fs::write(root.join("docs/adr/0001-x.md"), adr).unwrap();
    git(&["init", "-q", "-b", "main", "."], root);
    git(
        &["-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"],
        root,
    );
    git(
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-qm",
            "init",
        ],
        root,
    );
    let contract = documentation_contract::load_contract(&root.join("contract.json")).unwrap();

    // Body edit to an accepted ADR -> DOC103.
    let edited = adr.replace("Original decision.", "Completely different decision.");
    std::fs::write(root.join("docs/adr/0001-x.md"), edited).unwrap();
    let result = documentation_analyzer::analyze(
        root,
        &contract,
        &AnalyzeOptions {
            base: Some("HEAD".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC103"),
        "expected DOC103, got: {:?}",
        result.diagnostics
    );

    // Metadata-only edit (front-matter date changes, body identical) -> no
    // DOC103 (typo fixes / metadata updates are explicitly allowed).
    let meta_edit = adr.replace("date: 2026-12-07", "date: 2026-12-08");
    std::fs::write(root.join("docs/adr/0001-x.md"), meta_edit).unwrap();
    let result2 = documentation_analyzer::analyze(
        root,
        &contract,
        &AnalyzeOptions {
            base: Some("HEAD".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        !result2.diagnostics.iter().any(|d| d.id == "DOC103"),
        "metadata-identical tree must not flag DOC103, got: {:?}",
        result2.diagnostics
    );
}

#[test]
fn forbidden_status_transition_is_doc104() {
    require_git();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let contract_text = r#"{
      "schemaVersion": 1,
      "documentTypes": [{
        "name": "adr",
        "paths": ["docs/adr/*.md"],
        "requiredMetadata": ["id", "status", "date"],
        "requiredSections": ["Context", "Decision"],
        "allowedStatuses": ["proposed", "accepted"],
        "statusTransitions": {"proposed": ["accepted"], "accepted": []},
        "uniqueIds": true
      }]
    }"#;
    std::fs::create_dir_all(root.join("docs/adr")).unwrap();
    std::fs::write(root.join("contract.json"), contract_text).unwrap();
    let adr =
        "---\nid: 0001\nstatus: accepted\ndate: 2026-12-07\n---\n\n# T\n\n## Context\n\nC.\n\n## Decision\n\nD.\n";
    std::fs::write(root.join("docs/adr/0001-x.md"), adr).unwrap();
    git(&["init", "-q", "-b", "main", "."], root);
    git(
        &["-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"],
        root,
    );
    git(
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-qm",
            "init",
        ],
        root,
    );
    let contract = documentation_contract::load_contract(&root.join("contract.json")).unwrap();
    // accepted -> proposed is not in the map (accepted: []) -> DOC104.
    let demoted = adr.replace("status: accepted", "status: proposed");
    std::fs::write(root.join("docs/adr/0001-x.md"), demoted).unwrap();
    let result = documentation_analyzer::analyze(
        root,
        &contract,
        &AnalyzeOptions {
            base: Some("HEAD".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        result.diagnostics.iter().any(|d| d.id == "DOC104"),
        "expected DOC104, got: {:?}",
        result.diagnostics
    );
}

#[test]
fn contract_rejects_unknown_fields() {
    let bad = serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [],
        "bogus": true
    });
    let res: Result<documentation_contract::Contract, _> = serde_json::from_value(bad);
    assert!(res.is_err());
}
