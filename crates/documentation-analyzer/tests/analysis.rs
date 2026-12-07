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
