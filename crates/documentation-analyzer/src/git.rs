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
///   (`git diff base --name-status -z` plus untracked handling is out of
///   scope for P0; staged+unstaged tracked changes are covered).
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
        git(root, &["rev-parse", "--verify", &format!("{h}^{{commit}}")])
            .map_err(|_| GitError::UnknownBase(h.to_string()))?;
        owned.push(h.to_string());
    }
    let arg_refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("-c")
            .arg("core.quotepath=false")
            .arg("--no-pager")
            .args(&arg_refs)
            .output()
            .map_err(|e| GitError::Command(format!("failed to spawn git: {e}")))?
            .stdout,
    )
    .to_string();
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
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(changes)
}
