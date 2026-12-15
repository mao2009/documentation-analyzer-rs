//! Change-triggered creation/update obligations (DOC101/DOC102/DOC108).

use std::path::Path;

use documentation_contract::Contract;
use glob::Pattern;

use crate::git::{ChangeStatus, FileChange};
use crate::{Diagnostic, Severity};

fn matches(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| {
        Pattern::new(p)
            .map(|pat| {
                pat.matches_with(
                    path,
                    glob::MatchOptions {
                        case_sensitive: true,
                        require_literal_separator: true,
                        require_literal_leading_dot: false,
                    },
                )
            })
            .unwrap_or(false)
    })
}

/// Returns true when `base` and `head` carry the same tokens modulo
/// whitespace (comparison via `split_whitespace` token streams).
pub fn is_whitespace_only_change(base: &str, head: &str) -> bool {
    base.split_whitespace().collect::<Vec<_>>() == head.split_whitespace().collect::<Vec<_>>()
}

/// Read-only fetch of a path's content at `base` via
/// [`git::show_blob`](crate::git::show_blob) (argument vector, no shell).
/// `base` should be the pinned commit SHA the diff was computed against so
/// every blob in one analysis shares a single snapshot. Returns `None` when
/// the blob is unreadable (e.g. new file) so callers can fail soft.
fn base_content(root: &Path, base: &str, path: &str) -> Option<String> {
    crate::git::show_blob(root, base, path)
}

pub fn check_change_requirements(
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    // Legacy entry point: whitespace-only evasion check is skipped because
    // no repo root / base commit was provided.
    check_inner(contract, changes, diagnostics, None);
}

/// Change-obligation check with whitespace-only evasion detection.
///
/// `root` is the worktree root and `base` the base commit (or revision) the
/// diff was computed against. The revision is pinned to its commit SHA once
/// so every base-blob fetch in this call shares the same snapshot as
/// [`crate::git::compute_changes`]. For each Modified doc change that
/// satisfies a requirement, the base blob (`git show <base-sha>:<path>`) is
/// compared against the worktree file; a whitespace-only delta emits a
/// DOC102 error. Unreadable base content (new file) or unreadable worktree
/// content is skipped fail-soft.
pub fn check_change_requirements_with_content(
    root: &Path,
    base: &str,
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
) {
    check_inner(contract, changes, diagnostics, Some((root, base)));
}

fn check_inner(
    contract: &Contract,
    changes: &[FileChange],
    diagnostics: &mut Vec<Diagnostic>,
    content_ctx: Option<(&Path, &str)>,
) {
    // DOC108: a deleted file that classifies into a documentType under the
    // real discovery classifier (paths + exclude + first-match-wins, R8).
    // Under `git diff --no-renames` a rename surfaces as an Added +
    // Deleted pair, so the delete side still fires DOC108 here while the
    // added side can satisfy obligations below.
    for c in changes {
        if c.status != ChangeStatus::Deleted {
            continue;
        }
        // Same evaluation discovery uses: a deleted path that is excluded
        // or shadowed into another type is not a deletion of that type.
        // A classification error (only possible with an unvalidated
        // contract carrying a bad glob) yields None here; via analyze()
        // that case is unreachable because discovery hard-errors first.
        let classified = crate::discovery::classify(&c.path, contract).unwrap_or(None);
        if let Some(name) = classified {
            if let Some(dt) = contract.document_type(&name) {
                diagnostics.push(Diagnostic {
                    id: "DOC108".to_string(),
                    severity: Severity::Error,
                    message: format!("document '{}' of type '{}' was deleted", c.path, dt.name),
                    document_type: Some(dt.name.clone()),
                    path: c.path.clone(),
                    line: None,
                    column: None,
                    contract_ref: Some(format!("documentTypes[{}]", dt.name)),
                    expected: Some("document preserved".to_string()),
                    actual: Some("document deleted".to_string()),
                    remediation: Some("Restore the document or obtain Owner approval.".to_string()),
                });
            }
        }
    }

    for req in &contract.change_requirements {
        let triggered: Vec<&FileChange> = changes
            .iter()
            .filter(|c| c.status != ChangeStatus::Deleted && matches(&req.when.paths, &c.path))
            .collect();
        if triggered.is_empty() {
            continue;
        }
        // What would satisfy this requirement?
        let satisfying: Vec<&FileChange> = if let Some(dt) = &req.require.document_type {
            changes
                .iter()
                .filter(|c| {
                    matches_doc_type(contract, dt, &c.path)
                        && change_kind_ok(&req.require.change, c.status)
                })
                .collect()
        } else {
            changes
                .iter()
                .filter(|c| {
                    matches(&req.require.paths, &c.path)
                        && change_kind_ok(&req.require.change, c.status)
                })
                .collect()
        };
        if !satisfying.is_empty() {
            // Whitespace-only evasion: the satisfying doc edit carries no
            // token change relative to base. The base revision is pinned
            // once so all fetches share one snapshot.
            if let Some((root, base)) = content_ctx {
                let pinned =
                    crate::git::resolve_base(root, base).unwrap_or_else(|_| base.to_string());
                for c in &satisfying {
                    if c.status != ChangeStatus::Modified {
                        continue;
                    }
                    let Some(base_text) = base_content(root, &pinned, &c.path) else {
                        continue;
                    };
                    let Ok(head_text) = std::fs::read_to_string(root.join(&c.path)) else {
                        continue;
                    };
                    if is_whitespace_only_change(&base_text, &head_text) {
                        diagnostics.push(Diagnostic {
                            id: "DOC102".to_string(),
                            severity: Severity::Error,
                            message: format!(
                                "documentation change is whitespace-only: '{}' (requirement '{}')",
                                c.path, req.id
                            ),
                            document_type: req.require.document_type.clone(),
                            path: c.path.clone(),
                            line: None,
                            column: None,
                            contract_ref: Some(format!("changeRequirements[{}]", req.id)),
                            expected: Some("substantive documentation update".to_string()),
                            actual: Some("whitespace-only change".to_string()),
                            remediation: Some(
                                "Update the documentation content, not just whitespace."
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
            continue;
        }
        let kinds: Vec<String> = triggered
            .iter()
            .map(|c| format!("{} ({})", c.path, c.status.as_str()))
            .collect();
        if req.require.document_type.is_some() {
            diagnostics.push(Diagnostic {
                id: "DOC101".to_string(),
                severity: Severity::Error,
                message: format!(
                    "change '{}' requires a '{}' document to be added or modified (triggered by: {})",
                    req.id,
                    req.require.document_type.as_deref().unwrap_or("?"),
                    kinds.join(", ")
                ),
                document_type: req.require.document_type.clone(),
                path: triggered[0].path.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("changeRequirements[{}]", req.id)),
                expected: Some(format!(
                    "{} document {}",
                    req.require.document_type.as_deref().unwrap_or("?"),
                    req.require.change
                )),
                actual: Some("no matching document change".to_string()),
                remediation: Some("Add or update the required document in the same change.".to_string()),
            });
        } else {
            diagnostics.push(Diagnostic {
                id: "DOC102".to_string(),
                severity: Severity::Error,
                message: format!(
                    "change '{}' requires documentation update under {:?} (triggered by: {})",
                    req.id,
                    req.require.paths,
                    kinds.join(", ")
                ),
                document_type: None,
                path: triggered[0].path.clone(),
                line: None,
                column: None,
                contract_ref: Some(format!("changeRequirements[{}]", req.id)),
                expected: Some(format!(
                    "paths {:?} {}",
                    req.require.paths, req.require.change
                )),
                actual: Some("no matching documentation change".to_string()),
                remediation: Some(
                    "Update the required documentation in the same change.".to_string(),
                ),
            });
        }
    }
}

/// R8: obligation satisfaction uses discovery's real classifier (paths +
/// exclude + first-match-wins order), not a paths-only approximation. A
/// path satisfies a documentType obligation only when it classifies into
/// exactly that type. Classification errors (unvalidated bad globs,
/// unreachable via analyze()) fail closed toward "does not satisfy" so
/// the DOC101 obligation still fires.
fn matches_doc_type(contract: &Contract, doc_type: &str, path: &str) -> bool {
    crate::discovery::classify(path, contract).is_ok_and(|t| t.as_deref() == Some(doc_type))
}

fn change_kind_ok(required: &str, status: ChangeStatus) -> bool {
    match required {
        "added" => status == ChangeStatus::Added,
        "modified" => status == ChangeStatus::Modified || status == ChangeStatus::Renamed,
        "added-or-modified" => {
            status == ChangeStatus::Added
                || status == ChangeStatus::Modified
                || status == ChangeStatus::Renamed
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn contract_for_evasion() -> Contract {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "guide",
                "paths": ["docs/*.md"]
            }],
            "changeRequirements": [{
                "id": "cr-src",
                "when": {"paths": ["src/*.rs"]},
                "require": {"documentType": "guide", "change": "added-or-modified"}
            }]
        }))
        .unwrap()
    }

    #[test]
    fn whitespace_compare_ignores_spacing() {
        assert!(is_whitespace_only_change("hello world\n", "hello   world"));
        assert!(is_whitespace_only_change("a\tb\r\nc", "a b c\n"));
        assert!(is_whitespace_only_change("", "  \n\t "));
    }

    #[test]
    fn whitespace_compare_detects_token_change() {
        assert!(!is_whitespace_only_change("hello world", "hello rust"));
        assert!(!is_whitespace_only_change("hello", "hello world"));
        assert!(!is_whitespace_only_change("", "content"));
    }

    #[test]
    fn deleted_document_emits_doc108() {
        let contract = contract_for_evasion();
        let changes = vec![FileChange {
            path: "docs/guide.md".to_string(),
            status: ChangeStatus::Deleted,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC108"
                && d.severity == Severity::Error
                && d.path == "docs/guide.md"),
            "expected DOC108, got: {diags:?}"
        );
    }

    #[test]
    fn deleted_non_document_emits_no_doc108() {
        let contract = contract_for_evasion();
        let changes = vec![FileChange {
            path: "src/app.rs".to_string(),
            status: ChangeStatus::Deleted,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(diags.iter().all(|d| d.id != "DOC108"));
    }

    #[test]
    fn legacy_entry_point_skips_whitespace_check() {
        // Same satisfying change, but without repo content the legacy entry
        // point must stay silent (no DOC102 warning).
        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.is_empty(),
            "satisfied requirement must emit nothing via legacy entry: {diags:?}"
        );
    }

    fn git_available() -> bool {
        std::process::Command::new("git")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// Required-environment gate: missing git is a test FAILURE, never a
    /// silent pass.
    fn require_git() {
        assert!(
            git_available(),
            "git is required for this test but was not found in PATH"
        );
    }

    fn git_run(root: &Path, args: &[&str]) -> bool {
        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("-c")
            .arg("core.quotepath=false")
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn git_stdout(root: &Path, args: &[&str]) -> Option<String> {
        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("-c")
            .arg("core.quotepath=false")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
    }

    #[test]
    fn whitespace_only_edit_emits_doc102_error() {
        require_git();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(git_run(&root, &["init", "-q"]));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/app.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello world\n").unwrap();
        assert!(git_run(&root, &["add", "."]));
        assert!(git_run(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@test",
                "commit",
                "-qm",
                "init"
            ],
        ));
        // Real code change + whitespace-only doc touch-up.
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(1); }\n").unwrap();
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello   world\n").unwrap();

        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements_with_content(&root, "HEAD", &contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC102"
                && d.severity == Severity::Error
                && d.message
                    .contains("documentation change is whitespace-only")),
            "expected DOC102 whitespace-only error, got: {diags:?}"
        );
    }

    #[test]
    fn substantive_edit_emits_no_whitespace_warning() {
        require_git();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(git_run(&root, &["init", "-q"]));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/app.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello world\n").unwrap();
        assert!(git_run(&root, &["add", "."]));
        assert!(git_run(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@test",
                "commit",
                "-qm",
                "init"
            ],
        ));
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(1); }\n").unwrap();
        std::fs::write(
            root.join("docs/guide.md"),
            "# Guide\n\nhello brave new world\n",
        )
        .unwrap();

        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements_with_content(&root, "HEAD", &contract, &changes, &mut diags);
        assert!(
            diags.is_empty(),
            "substantive doc edit must not warn, got: {diags:?}"
        );
    }

    #[test]
    fn pinned_base_sha_matches_revision_name_for_whitespace_check() {
        require_git();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(git_run(&root, &["init", "-q"]));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/app.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello world\n").unwrap();
        assert!(git_run(&root, &["add", "."]));
        assert!(git_run(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@test",
                "commit",
                "-qm",
                "init"
            ],
        ));
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(1); }\n").unwrap();
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello   world\n").unwrap();

        let head_sha = git_stdout(&root, &["rev-parse", "HEAD"]).unwrap();
        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut via_rev = Vec::new();
        check_change_requirements_with_content(&root, "HEAD", &contract, &changes, &mut via_rev);
        let mut via_sha = Vec::new();
        check_change_requirements_with_content(
            &root,
            head_sha.as_str(),
            &contract,
            &changes,
            &mut via_sha,
        );
        assert!(
            via_rev
                .iter()
                .any(|d| d.id == "DOC102" && d.message.contains("whitespace-only")),
            "revision-name base must flag whitespace-only, got: {via_rev:?}"
        );
        assert_eq!(
            via_rev.len(),
            via_sha.len(),
            "pinned SHA and revision name must agree: {via_rev:?} vs {via_sha:?}"
        );
    }

    #[test]
    fn rename_added_plus_deleted_satisfies_obligation_and_fires_doc108() {
        // Under --no-renames a rename is an Added + Deleted pair: the delete
        // side must fire DOC108 while the added side satisfies the change
        // obligation (no DOC101).
        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/renamed.md".to_string(),
                status: ChangeStatus::Added,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Deleted,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC108"
                && d.severity == Severity::Error
                && d.path == "docs/guide.md"),
            "rename delete side must fire DOC108, got: {diags:?}"
        );
        assert!(
            diags.iter().all(|d| d.id != "DOC101"),
            "added rename destination satisfies the obligation (no DOC101), got: {diags:?}"
        );
    }

    #[test]
    fn rename_delete_without_added_side_still_fires_both_doc108_and_doc101() {
        // Delete side alone cannot satisfy an added-or-modified obligation:
        // expect DOC108 for the deleted doc plus DOC101 for the unsatisfied
        // src trigger.
        let contract = contract_for_evasion();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Deleted,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags
                .iter()
                .any(|d| d.id == "DOC108" && d.path == "docs/guide.md"),
            "expected DOC108, got: {diags:?}"
        );
        assert!(
            diags.iter().any(|d| d.id == "DOC101"),
            "expected DOC101 when only the delete side remains, got: {diags:?}"
        );
    }

    #[test]
    fn obligation_matrix_added_modified_deleted() {
        let contract = contract_for_evasion();
        // Added doc satisfies.
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Added,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(diags.is_empty(), "Added doc must satisfy, got: {diags:?}");

        // Modified doc satisfies (legacy entry skips whitespace check).
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.is_empty(),
            "Modified doc must satisfy, got: {diags:?}"
        );

        // No doc change at all => DOC101.
        let changes = vec![FileChange {
            path: "src/app.rs".to_string(),
            status: ChangeStatus::Modified,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC101"),
            "missing doc must fire DOC101, got: {diags:?}"
        );

        // Deleted trigger alone never fires an obligation (filtered out).
        let changes = vec![FileChange {
            path: "src/app.rs".to_string(),
            status: ChangeStatus::Deleted,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().all(|d| d.id != "DOC101" && d.id != "DOC102"),
            "deleted trigger must not fire obligations, got: {diags:?}"
        );

        // Untracked (Added) trigger requires a doc as well.
        let changes = vec![FileChange {
            path: "src/new.rs".to_string(),
            status: ChangeStatus::Added,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC101"),
            "untracked src trigger without doc must fire DOC101, got: {diags:?}"
        );
    }

    // R8: obligation satisfaction must use the REAL classifier (paths +
    // exclude + first-match-wins), exactly like discovery. An update to a
    // file excluded from the required type must NOT satisfy the obligation.
    fn contract_with_exclude() -> Contract {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "guide",
                "paths": ["docs/*.md"],
                "exclude": ["docs/draft-*.md"]
            }],
            "changeRequirements": [{
                "id": "cr-src",
                "when": {"paths": ["src/*.rs"]},
                "require": {"documentType": "guide", "change": "added-or-modified"}
            }]
        }))
        .unwrap()
    }

    #[test]
    fn r8_excluded_file_update_does_not_satisfy() {
        let contract = contract_with_exclude();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/draft-x.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC101"),
            "excluded file must not satisfy the guide obligation, got: {diags:?}"
        );
    }

    #[test]
    fn r8_excluded_file_delete_emits_no_doc108() {
        // DOC108 uses the same real classification: deleting an excluded
        // file is not deleting a classified document.
        let contract = contract_with_exclude();
        let changes = vec![FileChange {
            path: "docs/draft-x.md".to_string(),
            status: ChangeStatus::Deleted,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().all(|d| d.id != "DOC108"),
            "excluded file deletion must not fire DOC108, got: {diags:?}"
        );
    }

    // R8: first-match-wins. docs/guide-x.md is shadowed by the earlier
    // "note" type, so it classifies as "note" and must NOT satisfy a
    // "guide" obligation (nor fire DOC108 as a guide).
    fn contract_with_overlap() -> Contract {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [
                {"name": "note", "paths": ["docs/*.md"]},
                {"name": "guide", "paths": ["docs/guide-*.md"]}
            ],
            "changeRequirements": [{
                "id": "cr-src",
                "when": {"paths": ["src/*.rs"]},
                "require": {"documentType": "guide", "change": "added-or-modified"}
            }]
        }))
        .unwrap()
    }

    #[test]
    fn r8_shadowed_type_does_not_satisfy() {
        let contract = contract_with_overlap();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide-x.md".to_string(),
                status: ChangeStatus::Added,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.iter().any(|d| d.id == "DOC101"),
            "shadowed type must not satisfy the guide obligation, got: {diags:?}"
        );
    }

    #[test]
    fn r8_shadowed_type_delete_emits_no_doc108_as_guide() {
        let contract = contract_with_overlap();
        let changes = vec![FileChange {
            path: "docs/guide-x.md".to_string(),
            status: ChangeStatus::Deleted,
        }];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        // The file classifies as "note", so DOC108 (if any) must name
        // "note", never the shadowed "guide".
        assert!(
            diags
                .iter()
                .all(|d| d.id != "DOC108" || d.document_type.as_deref() == Some("note")),
            "DOC108 must use real classification, got: {diags:?}"
        );
    }

    #[test]
    fn r8_correct_file_still_satisfies() {
        // A file that genuinely classifies into the required type keeps
        // satisfying the obligation (no DOC101).
        let contract = contract_with_exclude();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/guide.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.is_empty(),
            "genuinely classified file must satisfy, got: {diags:?}"
        );
    }

    #[test]
    fn r8_require_paths_obligations_unchanged() {
        // Pure path requirements (no documentType) keep the legacy
        // paths-only matching: docs/draft-x.md still satisfies
        // require.paths ["docs/*.md"].
        let contract: Contract = serde_json::from_value(json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "guide",
                "paths": ["docs/*.md"],
                "exclude": ["docs/draft-*.md"]
            }],
            "changeRequirements": [{
                "id": "cr-src",
                "when": {"paths": ["src/*.rs"]},
                "require": {"paths": ["docs/*.md"], "change": "added-or-modified"}
            }]
        }))
        .unwrap();
        let changes = vec![
            FileChange {
                path: "src/app.rs".to_string(),
                status: ChangeStatus::Modified,
            },
            FileChange {
                path: "docs/draft-x.md".to_string(),
                status: ChangeStatus::Modified,
            },
        ];
        let mut diags = Vec::new();
        check_change_requirements(&contract, &changes, &mut diags);
        assert!(
            diags.is_empty(),
            "require.paths matching is unchanged, got: {diags:?}"
        );
    }
}
