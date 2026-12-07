//! Change-triggered creation/update obligations (DOC101/DOC102/DOC108).

use std::path::Path;
use std::process::Command;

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
/// `git show <base>:<path>` (argument vector, no shell).
/// Returns `None` when the blob is unreadable (e.g. new file) so callers
/// can fail soft.
fn base_content(root: &Path, base: &str, path: &str) -> Option<String> {
    let spec = format!("{base}:{path}");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("--no-pager")
        .arg("show")
        .arg(&spec)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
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
/// diff was computed against. For each Modified doc change that satisfies a
/// requirement, the base blob (`git show <base>:<path>`) is compared against
/// the worktree file; a whitespace-only delta emits a DOC102 warning.
/// Unreadable base content (new file) or unreadable worktree content is
/// skipped fail-soft.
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
    // DOC108: a deleted file that matches a documentType paths pattern.
    for c in changes {
        if c.status != ChangeStatus::Deleted {
            continue;
        }
        if let Some(dt) = contract
            .document_types
            .iter()
            .find(|dt| matches(&dt.paths, &c.path))
        {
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
            // token change relative to base.
            if let Some((root, base)) = content_ctx {
                for c in &satisfying {
                    if c.status != ChangeStatus::Modified {
                        continue;
                    }
                    let Some(base_text) = base_content(root, base, &c.path) else {
                        continue;
                    };
                    let Ok(head_text) = std::fs::read_to_string(root.join(&c.path)) else {
                        continue;
                    };
                    if is_whitespace_only_change(&base_text, &head_text) {
                        diagnostics.push(Diagnostic {
                            id: "DOC102".to_string(),
                            severity: Severity::Warning,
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

fn matches_doc_type(contract: &Contract, doc_type: &str, path: &str) -> bool {
    contract
        .document_type(doc_type)
        .is_some_and(|dt| matches(&dt.paths, path))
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

    #[test]
    fn whitespace_only_edit_emits_doc102_warning() {
        if !git_available() {
            return;
        }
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
                && d.severity == Severity::Warning
                && d.message
                    .contains("documentation change is whitespace-only")),
            "expected DOC102 whitespace-only warning, got: {diags:?}"
        );
    }

    #[test]
    fn substantive_edit_emits_no_whitespace_warning() {
        if !git_available() {
            return;
        }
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
}
