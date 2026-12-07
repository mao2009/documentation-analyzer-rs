//! Read-only git operations via the `git` CLI.
//!
//! - Never shells out through a shell: `Command` with an argument vector.
//! - `--no-pager`, `-c core.quotepath=false`, `-C <root>` always.
//! - Unknown `git` flags from the contract/CLI are never forwarded.
//! - A missing base commit is an error (fail-closed), never a silent pass.

use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub status: ChangeStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

impl ChangeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeStatus::Added => "added",
            ChangeStatus::Modified => "modified",
            ChangeStatus::Deleted => "deleted",
            ChangeStatus::Renamed => "renamed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("git command failed: {0}")]
    Command(String),
    #[error("base commit '{0}' cannot be resolved")]
    UnknownBase(String),
    #[error("not a git repository: {0}")]
    NotARepo(String),
}

/// Reject revision-like inputs that start with `-` so values such as
/// `--help` can never be parsed as git flags (defense in depth; no shell
/// is used, but git would still interpret leading-dash positionals).
/// Valid refs, SHAs, and `HEAD`-family expressions never start with `-`.
pub(crate) fn reject_flag_like(value: &str) -> Result<(), GitError> {
    if value.starts_with('-') {
        return Err(GitError::UnknownBase(value.to_string()));
    }
    Ok(())
}

/// Read-only blob fetch: `git show <base>:<path>` (argument vector).
/// Returns `None` when unreadable so callers can fail soft.
pub fn show_blob(root: &Path, base: &str, path: &str) -> Option<String> {
    reject_flag_like(base).ok()?;
    reject_flag_like(path).ok()?;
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

fn git(root: &Path, args: &[&str]) -> Result<String, GitError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("--no-pager")
        .args(args)
        .output()
        .map_err(|e| GitError::Command(format!("failed to spawn git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(GitError::Command(stderr));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Verify `base` resolves to a commit. Used to fail closed before diffing.
pub fn resolve_base(root: &Path, base: &str) -> Result<String, GitError> {
    reject_flag_like(base)?;
    let out = git(
        root,
        &["rev-parse", "--verify", &format!("{base}^{{commit}}")],
    )
    .map_err(|_| GitError::UnknownBase(base.to_string()))?;
    Ok(out.trim().to_string())
}

/// Compute the change list between `base` and `head` (default: worktree).
///
/// - `base` must resolve; otherwise [`GitError::UnknownBase`].
/// - `head=None` means the current worktree including staged changes
///   (`git diff base --name-status -z`) plus untracked files (via
///   `git ls-files --others --exclude-standard -z`, reported as Added).
pub fn compute_changes(
    root: &Path,
    base: Option<&str>,
    head: Option<&str>,
) -> Result<Vec<FileChange>, GitError> {
    let base = base.unwrap_or("HEAD");
    let base_sha = resolve_base(root, base)?;
    let mut owned: Vec<String> = vec![
        "diff".to_string(),
        "--name-status".to_string(),
        "-z".to_string(),
        "--no-renames".to_string(),
        base_sha,
    ];
    if let Some(h) = head {
        // Resolve head to fail closed as well.
        reject_flag_like(h)?;
        git(root, &["rev-parse", "--verify", &format!("{h}^{{commit}}")])
            .map_err(|_| GitError::UnknownBase(h.to_string()))?;
        owned.push(h.to_string());
    }
    let arg_refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = git(root, &arg_refs)?;
    // -z output: STATUS\0PATH\0STATUS\0PATH\0...
    let mut changes = Vec::new();
    let mut parts = out.split('\0');
    while let Some(status) = parts.next() {
        if status.is_empty() {
            break;
        }
        let path = match parts.next() {
            Some(p) if !p.is_empty() => p,
            _ => break,
        };
        let st = match status.chars().next().unwrap_or('M') {
            'A' => ChangeStatus::Added,
            'D' => ChangeStatus::Deleted,
            'R' => ChangeStatus::Renamed,
            _ => ChangeStatus::Modified,
        };
        changes.push(FileChange {
            path: path.to_string(),
            status: st,
        });
    }
    // Worktree diffs (head=None) also surface untracked files as Added so
    // new documents cannot slip past change obligations. Fail-soft: if the
    // untracked listing fails, keep the tracked diff rather than erroring.
    if head.is_none() {
        if let Ok(untracked) = git(root, &["ls-files", "--others", "--exclude-standard", "-z"]) {
            for p in untracked.split('\0') {
                if p.is_empty() {
                    continue;
                }
                if changes.iter().any(|c| c.path == p) {
                    continue;
                }
                changes.push(FileChange {
                    path: p.to_string(),
                    status: ChangeStatus::Added,
                });
            }
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn git_run(root: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("-c")
            .arg("core.quotepath=false")
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn init_repo_with_commit() -> Option<(tempfile::TempDir, std::path::PathBuf)> {
        let dir = tempfile::tempdir().ok()?;
        let root = dir.path().to_path_buf();
        if !git_run(&root, &["init", "-q"]) {
            return None;
        }
        std::fs::create_dir_all(root.join("docs")).ok()?;
        std::fs::create_dir_all(root.join("src")).ok()?;
        std::fs::write(root.join("src/app.rs"), "fn main() {}\n").ok()?;
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nhello world\n").ok()?;
        if !git_run(&root, &["add", "."]) {
            return None;
        }
        if !git_run(
            &root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@test",
                "commit",
                "-qm",
                "init",
            ],
        ) {
            return None;
        }
        Some((dir, root))
    }

    #[test]
    fn unknown_base_fails_closed() {
        if !git_available() {
            return;
        }
        let Some((_dir, root)) = init_repo_with_commit() else {
            return;
        };
        let err = compute_changes(&root, Some("nonexistent-base-xyz"), None).unwrap_err();
        assert!(matches!(err, GitError::UnknownBase(_)));
    }

    #[test]
    fn untracked_files_are_reported_as_added() {
        if !git_available() {
            return;
        }
        let Some((_dir, root)) = init_repo_with_commit() else {
            return;
        };
        std::fs::write(root.join("docs/new.md"), "# New\n").unwrap();
        let changes = compute_changes(&root, Some("HEAD"), None).unwrap();
        let hit = changes
            .iter()
            .find(|c| c.path == "docs/new.md")
            .unwrap_or_else(|| panic!("untracked docs/new.md missing: {changes:?}"));
        assert_eq!(hit.status, ChangeStatus::Added);
    }

    #[test]
    fn commit_to_commit_diff_excludes_untracked() {
        if !git_available() {
            return;
        }
        let Some((_dir, root)) = init_repo_with_commit() else {
            return;
        };
        // Second commit so HEAD~1 -> HEAD is a valid commit range.
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(1); }\n").unwrap();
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
                "second",
            ],
        ));
        std::fs::write(root.join("docs/untracked.md"), "# U\n").unwrap();
        let changes = compute_changes(&root, Some("HEAD~1"), Some("HEAD")).unwrap();
        assert!(
            changes.iter().all(|c| c.path != "docs/untracked.md"),
            "commit-range diff must not include untracked files: {changes:?}"
        );
        assert!(changes.iter().any(|c| c.path == "src/app.rs"));
    }
}
