//! CLI-level coverage for the opt-in `--format json-report` envelope.
//!
//! Each test builds an isolated temp tree/repo, runs the real binary, and
//! asserts the verification-coverage model. The legacy `json` format is
//! pinned separately so the new envelope can never leak into it.

use std::path::Path;
use std::process::{Command, Output};

const CONTRACT: &str = r#"{
  "schemaVersion": 1,
  "documentTypes": [
    {
      "name": "guide",
      "paths": ["docs/*.md"],
      "requiredMetadata": [],
      "requiredSections": [],
      "uniqueIds": false,
      "allowEmptySections": true
    }
  ],
  "changeRequirements": []
}
"#;

const PROTECTED_CONTRACT: &str = r#"{
  "schemaVersion": 1,
  "documentTypes": [
    {"name": "guide", "paths": ["docs/*.md"], "uniqueIds": false, "allowEmptySections": true}
  ],
  "changeRequirements": [],
  "protected": {"paths": ["documentation.contract.json"]}
}
"#;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_documentation-analyzer")
}

fn require_git() {
    assert!(
        Command::new("git")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false),
        "git is required for this test but was not found in PATH"
    );
}

fn check(root: &Path, extra: &[&str]) -> Output {
    Command::new(bin())
        .arg("check")
        .arg("--root")
        .arg(root)
        .args(extra)
        .output()
        .expect("run documentation-analyzer")
}

fn report(out: &Output) -> serde_json::Value {
    assert!(
        out.status.code().is_some(),
        "process must terminate normally; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be a JSON envelope ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn check_entry<'a>(report: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    report["verification"]["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {report}"))
}

fn git(root: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn init_repo(root: &Path) {
    assert!(git(root, &["init", "-q"]));
    assert!(git(root, &["config", "user.name", "test"]));
    assert!(git(root, &["config", "user.email", "test@test"]));
}

fn commit_all(root: &Path, msg: &str) {
    assert!(git(root, &["add", "-A"]));
    assert!(git(root, &["commit", "-qm", msg]));
}

fn head_sha(root: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(path, content).expect("write");
}

/// The legacy `json` output is a bare pretty-printed diagnostics array.
/// With no diagnostics that is exactly `[]` plus the println newline.
#[test]
fn legacy_json_format_is_byte_stable() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    let out = check(dir.path(), &["--format", "json"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "[]\n",
        "legacy json must stay a bare array"
    );
}

#[test]
fn no_base_no_trusted_is_worktree_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    write(dir.path(), "docs/a.md", "# A\n\nvalid\n");
    let out = check(dir.path(), &["--format", "json-report"]);
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["schemaVersion"], 1);
    assert_eq!(r["verification"]["outcome"], "worktree-only");

    let wt = check_entry(&r, "worktree");
    assert_eq!(wt["state"], "executed");
    assert_eq!(wt["result"], "pass");
    assert!(wt["required"].as_bool().unwrap());

    let bd = check_entry(&r, "base-diff");
    assert_eq!(bd["state"], "skipped");
    assert_eq!(bd["result"], "not-evaluated");
    assert_eq!(bd["reason"], "no-base-requested");

    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "skipped");
    assert_eq!(tc["result"], "not-evaluated");
    assert_eq!(tc["reason"], "trusted-contract-not-provided");
    assert!(!tc["required"].as_bool().unwrap());

    assert_eq!(r["verification"]["base"]["requested"], false);
    assert_eq!(
        r["verification"]["base"]["resolvedSha"],
        serde_json::Value::Null
    );
    assert_eq!(r["verification"]["base"]["contractAtBase"], "not-checked");
    assert_eq!(
        r["verification"]["trustedContract"]["source"],
        "caller-supplied"
    );
    assert_eq!(
        r["verification"]["trustedContract"]["correspondence"], "not-verified",
        "the tool never verifies the trusted file matches the base contract"
    );
    assert_eq!(
        r["verification"]["trustedContract"]["path"],
        serde_json::Value::Null
    );
}

#[test]
fn first_introduction_is_worktree_only() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base without contract");
    // Contract appears only in the worktree: base has no contract.
    write(root, "documentation.contract.json", CONTRACT);

    let out = check(root, &["--base", "HEAD", "--format", "json-report"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "first introduction stays allowed"
    );
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "worktree-only");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "not-applicable");
    assert_eq!(tc["result"], "not-evaluated");
    assert_eq!(tc["reason"], "contract-first-introduced");
    assert_eq!(r["verification"]["base"]["contractAtBase"], "absent");
}

#[test]
fn base_contract_present_and_trusted_passes() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with contract");

    let trusted = root.join("documentation.contract.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "pass");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "pass");
    assert!(tc["required"].as_bool().unwrap());
    assert_eq!(r["verification"]["base"]["contractAtBase"], "present");
    assert_eq!(
        r["verification"]["base"]["resolvedSha"],
        head_sha(root).as_str()
    );
    assert_eq!(
        r["verification"]["trustedContract"]["correspondence"],
        "not-verified"
    );
}

#[test]
fn relaxed_trusted_contract_fails() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    // Candidate contract: guide has no required sections.
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with contract");
    // Trusted contract demands a section the candidate dropped.
    write(
        root,
        "trusted.json",
        r#"{
          "schemaVersion": 1,
          "documentTypes": [{"name": "guide", "paths": ["docs/*.md"], "requiredSections": ["Context"]}],
          "changeRequirements": []
        }"#,
    );

    let trusted = root.join("trusted.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "fail");
    assert_eq!(
        r["verification"]["trustedContract"]["correspondence"],
        "not-verified"
    );
    assert!(
        r["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "DOC202"),
        "expected DOC202: {r}"
    );
}

#[test]
fn unresolvable_base_is_base_unavailable() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "init");

    let out = check(
        root,
        &["--base", "does-not-exist-xyz", "--format", "json-report"],
    );
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    let bd = check_entry(&r, "base-diff");
    assert_eq!(bd["state"], "error");
    assert_eq!(bd["result"], "not-evaluated");
    assert_eq!(bd["reason"], "base-unavailable");
    assert!(r["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == "DOC102"));
}

#[test]
fn invalid_trusted_contract_emits_error_envelope() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "init");
    write(root, "bad.json", "{not json");

    let trusted = root.join("bad.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "exit code must stay 2");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid trusted contract"),
        "stderr must keep the message: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "error");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "error");
    assert_eq!(tc["result"], "not-evaluated");
    assert_eq!(tc["reason"], "base-contract-invalid");
    // F1: contractAtBase comes from the base query, not the trusted file's
    // load error. The base contract is valid even though the trusted copy is
    // not.
    assert_eq!(r["verification"]["base"]["contractAtBase"], "present");

    // F1: with no --base nothing can be claimed about the base contract.
    let out = check(
        root,
        &[
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "error");
    assert_eq!(r["verification"]["base"]["requested"], false);
    assert_eq!(
        r["verification"]["base"]["resolvedSha"],
        serde_json::Value::Null
    );
    assert_eq!(r["verification"]["base"]["contractAtBase"], "not-checked");
    assert_eq!(
        check_entry(&r, "trusted-contract")["reason"],
        "base-contract-invalid"
    );
}

/// F2: the base query uses --contract, not a hardcoded default path.
#[test]
fn custom_contract_path_is_queried_at_base() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "contracts/doc.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with custom contract");
    let trusted = root.join("contracts/doc.json");

    let out = check(
        root,
        &[
            "--contract",
            "contracts/doc.json",
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "pass");
    assert_eq!(r["verification"]["base"]["contractAtBase"], "present");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "pass");
    assert!(tc["required"].as_bool().unwrap());
}

/// F5: an invalid candidate contract exits 2 but still emits an error
/// envelope when json-report is selected.
#[test]
fn invalid_candidate_contract_emits_error_envelope() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", "{not json");
    let out = check(dir.path(), &["--format", "json-report"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid contract"),
        "stderr must explain the failure: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "error");
    let wt = check_entry(&r, "worktree");
    assert_eq!(wt["state"], "error");
    assert_eq!(wt["result"], "not-evaluated");
    assert_eq!(wt["reason"], "analysis-error");
    assert_eq!(r["verification"]["base"]["contractAtBase"], "not-checked");
    assert_eq!(r["diagnostics"].as_array().unwrap().len(), 0);
}

/// F6: a passing trusted-contract check without a base is not a full pass.
#[test]
fn trusted_without_base_is_worktree_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    write(dir.path(), "docs/a.md", "# A\n\nvalid\n");
    let trusted = dir.path().join("documentation.contract.json");
    let out = check(
        dir.path(),
        &[
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "worktree-only");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "pass");
    assert_eq!(r["verification"]["base"]["requested"], false);
}

/// F6: trusted passing while the contract is absent at base is not a full
/// pass either (first introduction plus a caller-supplied check).
#[test]
fn trusted_with_absent_base_contract_is_worktree_only() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base without contract");
    write(root, "documentation.contract.json", CONTRACT);
    let trusted = root.join("documentation.contract.json");

    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "worktree-only");
    assert_eq!(r["verification"]["base"]["contractAtBase"], "absent");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "pass");
    assert!(!tc["required"].as_bool().unwrap());
}

#[test]
fn protected_path_without_trusted_fails() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", PROTECTED_CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base");
    // Touch the protected contract in the worktree.
    write(
        root,
        "documentation.contract.json",
        &PROTECTED_CONTRACT.replace("\"changeRequirements\": []", "\"changeRequirements\": [] "),
    );

    let out = check(root, &["--base", "HEAD", "--format", "json-report"]);
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    assert!(r["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == "DOC206"));
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "skipped");
    assert_eq!(tc["reason"], "trusted-contract-not-provided");
    assert!(
        tc["required"].as_bool().unwrap(),
        "contract exists at base, so the skipped check is required"
    );
}

#[test]
fn envelope_diagnostics_match_legacy_array() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    // Unclassified markdown under docs/ => DOC010.
    write(dir.path(), "docs/loose.md", "# Loose\n");

    let legacy = check(dir.path(), &["--format", "json"]);
    let envelope = check(dir.path(), &["--format", "json-report"]);
    assert_eq!(legacy.status.code(), envelope.status.code());
    let legacy_json: serde_json::Value =
        serde_json::from_slice(&legacy.stdout).expect("legacy array");
    let r = report(&envelope);
    assert_eq!(
        legacy_json, r["diagnostics"],
        "envelope diagnostics must be identical to the legacy array"
    );
}

#[test]
fn json_report_is_deterministic() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    write(dir.path(), "docs/a.md", "# A\n\nvalid\n");
    let first = check(dir.path(), &["--format", "json-report"]);
    let second = check(dir.path(), &["--format", "json-report"]);
    assert_eq!(first.stdout, second.stdout, "output must be byte-stable");
}

/// R6: with the contract present at base but no trusted contract, the
/// trusted-contract check is required and skipped. That must never produce a
/// full pass, even though worktree and base-diff checks passed.
#[test]
fn required_trusted_skipped_is_worktree_only() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with contract");

    let out = check(root, &["--base", "HEAD", "--format", "json-report"]);
    assert_eq!(out.status.code(), Some(0));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "worktree-only");
    assert_eq!(r["verification"]["base"]["contractAtBase"], "present");
    let wt = check_entry(&r, "worktree");
    assert_eq!(wt["state"], "executed");
    assert_eq!(wt["result"], "pass");
    let bd = check_entry(&r, "base-diff");
    assert_eq!(bd["state"], "executed");
    assert_eq!(bd["result"], "pass");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "skipped");
    assert_eq!(tc["result"], "not-evaluated");
    assert!(
        tc["required"].as_bool().unwrap(),
        "contract exists at base, so the skipped trusted check is required"
    );
}

/// R5: an older trusted contract (candidate is stricter) passes the
/// comparison, but the report still records that correspondence with the base
/// contract was not verified.
#[test]
fn old_contract_as_trusted_passes_without_correspondence_claim() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with older contract");
    // Candidate is stricter than the trusted (older) contract.
    write(
        root,
        "documentation.contract.json",
        r#"{
          "schemaVersion": 1,
          "documentTypes": [{
            "name": "guide", "paths": ["docs/*.md"],
            "requiredSections": ["Context"],
            "uniqueIds": false, "allowEmptySections": true
          }],
          "changeRequirements": []
        }"#,
    );
    write(root, "docs/a.md", "# A\n\n## Context\n\nvalid\n");
    write(root, "trusted.json", CONTRACT);

    let trusted = root.join("trusted.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "pass");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "pass");
    assert_eq!(
        r["verification"]["trustedContract"]["correspondence"], "not-verified",
        "a passing comparison does not prove the trusted file is the base contract"
    );
}

/// R5: a different trusted contract that drops a documentType is flagged
/// DOC201 and fails the trusted check; correspondence stays unverified.
#[test]
fn different_contract_as_trusted_reports_doc201() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(root, "documentation.contract.json", CONTRACT);
    write(root, "docs/a.md", "# A\n\nvalid\n");
    commit_all(root, "base with contract");
    write(
        root,
        "trusted.json",
        r#"{
          "schemaVersion": 1,
          "documentTypes": [
            {"name": "guide", "paths": ["docs/*.md"], "uniqueIds": false, "allowEmptySections": true},
            {"name": "adr", "paths": ["docs/adr/*.md"], "uniqueIds": true, "allowEmptySections": true}
          ],
          "changeRequirements": []
        }"#,
    );

    let trusted = root.join("trusted.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    let tc = check_entry(&r, "trusted-contract");
    assert_eq!(tc["state"], "executed");
    assert_eq!(tc["result"], "fail");
    assert_eq!(
        r["verification"]["trustedContract"]["correspondence"],
        "not-verified"
    );
    assert!(
        r["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "DOC201"),
        "expected DOC201: {r}"
    );
}

/// Legacy `text` output stays unchanged by the coverage model.
#[test]
fn legacy_text_format_is_unchanged() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "documentation.contract.json", CONTRACT);
    write(dir.path(), "docs/a.md", "# A\n\nvalid\n");
    let out = check(dir.path(), &["--format", "text"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "OK: no diagnostics\n");
}

/// DOC-R1 at the CLI boundary: a candidate contract that deletes the
/// Markdown-table rules still passes ordinary document validation, so only
/// the trusted-contract comparison can reject it. Exit code 1 and a DOC202
/// naming the removed rule are required.
#[test]
fn weakened_markdown_table_contract_fails_via_cli() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    let trusted_contract = r#"{
      "schemaVersion": 1,
      "documentTypes": [{ "name": "req", "paths": ["docs/req.md"] }],
      "markdownTables": [{
        "id": "reqs", "documentType": "req", "heading": "Requirements",
        "keyColumn": "ID", "requiredColumns": ["ID", "Status"],
        "columns": {
          "ID": { "pattern": "^FR-[0-9]{3}$" },
          "Status": { "enum": ["IMPLEMENTED", "NOT_IMPLEMENTED"] }
        }
      }],
      "idTraceability": [{
        "id": "trace", "definitions": { "table": "reqs", "column": "ID" },
        "references": [{ "table": "reqs", "column": "ID" }]
      }]
    }"#;
    // Candidate: the rules are gone, so document validation has nothing to
    // enforce and passes on its own.
    let weakened = r#"{
      "schemaVersion": 1,
      "documentTypes": [{ "name": "req", "paths": ["docs/req.md"] }]
    }"#;
    write(root, "documentation.contract.json", weakened);
    write(
        root,
        "docs/req.md",
        "# Requirements\n\n## Requirements\n\n| ID | Status |\n|---|---|\n| FR-001 | IMPLEMENTED |\n",
    );
    commit_all(root, "candidate with rules removed");
    write(root, "trusted.json", trusted_contract);
    let trusted = root.join("trusted.json");

    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "weakening must exit 1");
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    assert_eq!(check_entry(&r, "trusted-contract")["result"], "fail");
    let messages: Vec<&str> = r["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|d| d["id"] == "DOC202")
        .filter_map(|d| d["message"].as_str())
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("markdownTable 'reqs'")),
        "expected a DOC202 naming the removed table rule, got: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("idTraceability 'trace'")),
        "expected a DOC202 naming the removed trace rule, got: {messages:?}"
    );
}

/// CLI-level F07 case: dropping an opt-in idTraceability setting from the
/// candidate contract must be caught against the trusted contract and exit 1.
#[test]
fn relaxed_id_traceability_settings_fail() {
    require_git();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    write(
        root,
        "documentation.contract.json",
        r#"{
          "schemaVersion": 1,
          "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
          "markdownTables": [
            {"id": "defs", "documentType": "guide", "heading": "Defs", "keyColumn": "ID"},
            {"id": "refs", "documentType": "guide", "heading": "Refs", "keyColumn": "ID"}
          ],
          "idTraceability": [{
            "id": "trace",
            "definitions": {"table": "defs", "column": "ID"},
            "references": [{"table": "refs", "column": "ID"}]
          }]
        }"#,
    );
    write(
        root,
        "docs/defs.md",
        "# Defs\n\n## Defs\n\n| ID |\n|---|\n| X-001 |\n",
    );
    write(
        root,
        "docs/refs.md",
        "# Refs\n\n## Refs\n\n| ID |\n|---|\n| X-001 |\n",
    );
    commit_all(root, "candidate without range expansion");
    // Trusted contract requires the opt-in range expansion the candidate dropped.
    write(
        root,
        "trusted.json",
        r#"{
          "schemaVersion": 1,
          "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
          "markdownTables": [
            {"id": "defs", "documentType": "guide", "heading": "Defs", "keyColumn": "ID"},
            {"id": "refs", "documentType": "guide", "heading": "Refs", "keyColumn": "ID"}
          ],
          "idTraceability": [{
            "id": "trace",
            "definitions": {"table": "defs", "column": "ID"},
            "references": [{"table": "refs", "column": "ID"}],
            "referenceParsing": {"mode": "extract", "expandRanges": true},
            "prefixScope": {"include": ["X"]}
          }]
        }"#,
    );
    let trusted = root.join("trusted.json");
    let out = check(
        root,
        &[
            "--base",
            "HEAD",
            "--trusted-contract",
            trusted.to_str().unwrap(),
            "--format",
            "json-report",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(r["verification"]["outcome"], "fail");
    assert_eq!(check_entry(&r, "trusted-contract")["result"], "fail");
    assert!(
        r["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "DOC202"),
        "expected DOC202: {r}"
    );
}
