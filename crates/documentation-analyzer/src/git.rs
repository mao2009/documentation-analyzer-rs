//! Read-only git operations via the `git` CLI.
//!
//! - Never shells out through a shell: `Command` with an argument vector.
//! - `--no-pager`, `-c core.quotepath=false`, `-C <root>` always.
//! - Unknown `git` flags from the contract/CLI are never forwarded.
//! - A missing base commit is an error (fail-closed), never a silent pass.
//! - Snapshot consistency: `base`/`head` revisions are resolved to commit
//!   SHAs up front and the diff runs against those pinned SHAs. When `head`
//!   is `None` the worktree state is analyzed as-is (tracked diff plus
//!   untracked files). When `head` is `Some`, it must equal the worktree
//!   `HEAD` commit; otherwise analysis would read worktree files while
//!   obligations/history compare against a different snapshot, so the call
//!   fails closed with [`GitError::HeadMismatch`].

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
    #[error(
        "requested head '{0}' does not match worktree HEAD '{1}': checkout the requested revision or omit --head to analyze the worktree"
    )]
    HeadMismatch(String, String),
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
/// The `base` revision is pinned to its commit SHA first so history and
/// whitespace comparisons use the same snapshot the diff was computed
/// against. Returns `None` when unreadable so callers can fail soft
/// (e.g. new files have no base blob).
///
/// R7-b: a metadata-only size pre-check (`git cat-file -s
/// <base-sha>:<path>` against `discovery::MAX_DOCUMENT_BYTES`) runs
/// before the fetch on the SAME `<sha>:<path>` spec, so an over-cap blob
/// is skipped (returns `None`, fail-closed DOC102 downstream) without
/// ever buffering its bytes. Identity is preserved: both commands name
/// the identical pinned spec; only the buffering is skipped.
pub fn show_blob(root: &Path, base: &str, path: &str) -> Option<String> {
    reject_flag_like(base).ok()?;
    reject_flag_like(path).ok()?;
    // Pin to SHA: `resolve_base` runs `rev-parse --verify <base>^{commit}`.
    // A bare SHA resolves to itself, so callers that already pass a pinned
    // SHA pays one extra rev-parse but stay on the identical snapshot.
    let base_sha = resolve_base(root, base).ok()?;
    if base_sha.is_empty() {
        return None;
    }
    let spec = format!("{base_sha}:{path}");
    if blob_size_over_guard(root, &spec) {
        return None;
    }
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

/// Metadata-only size gate for [`show_blob`]: `git cat-file -s <spec>`
/// (argument vector, no shell) reports the blob size without materializing
/// any content. Returns true only when the size parses AND exceeds
/// [`crate::discovery::MAX_DOCUMENT_BYTES`]; every other outcome
/// (missing blob, unparsable output, spawn failure) returns false and
/// the caller falls through to `git show`, which fails closed (`None`)
/// on its own for those cases.
fn blob_size_over_guard(root: &Path, spec: &str) -> bool {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("--no-pager")
        .arg("cat-file")
        .arg("-s")
        .arg(spec)
        .output()
        .ok();
    let Some(output) = output else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    match text.trim().parse::<u64>() {
        Ok(size) => size > crate::discovery::MAX_DOCUMENT_BYTES,
        Err(_) => false,
    }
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
    String::from_utf8(output.stdout)
        .map_err(|e| GitError::Command(format!("git output was not valid UTF-8: {e}")))
}

/// Verify `base` resolves to a commit. Used to fail closed before diffing.
/// Returns the pinned commit SHA.
pub fn resolve_base(root: &Path, base: &str) -> Result<String, GitError> {
    reject_flag_like(base)?;
    let out = git(
        root,
        &["rev-parse", "--verify", &format!("{base}^{{commit}}")],
    )
    .map_err(|_| GitError::UnknownBase(base.to_string()))?;
    let sha = out.trim().to_string();
    if sha.is_empty() {
        return Err(GitError::UnknownBase(base.to_string()));
    }
    Ok(sha)
}

/// Presence of a contract file at a resolved base commit.
///
/// `Unreadable` is distinct from `Absent`: a git failure must never be
/// mistaken for "the contract did not exist yet" (which would falsely claim
/// first introduction and skip trusted-contract verification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobPresence {
    Present,
    Absent,
    Unreadable,
}

/// Presence of `contract_path` at the resolved base commit. One read-only
/// `git cat-file -e <sha>:<path>` query (argument vector, no shell). A
/// missing path is `Absent`; any other git failure (not a repository, bad
/// object, spawn failure) is `Unreadable`.
pub fn contract_at_base(root: &Path, base_sha: &str, contract_path: &Path) -> BlobPresence {
    if reject_flag_like(base_sha).is_err() {
        return BlobPresence::Unreadable;
    }
    let raw = contract_path.to_string_lossy();
    let rel = raw.strip_prefix("./").unwrap_or(&raw);
    if rel.is_empty() || rel.starts_with('-') {
        return BlobPresence::Unreadable;
    }
    let spec = format!("{base_sha}:{rel}");
    match Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("--no-pager")
        .arg("cat-file")
        .arg("-e")
        .arg(&spec)
        .output()
    {
        Ok(out) if out.status.success() => BlobPresence::Present,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            // Base SHA is already resolved; the only routine failure is a
            // path absent from that tree. Git phrases it differently when
            // the file exists in the worktree ("exists on disk, but not
            // in"), so both count as Absent. Everything else is
            // unreadable.
            if stderr.contains("does not exist in") || stderr.contains("exists on disk, but not in")
            {
                BlobPresence::Absent
            } else {
                BlobPresence::Unreadable
            }
        }
        Err(_) => BlobPresence::Unreadable,
    }
}

/// Parse `git diff --name-status -z` output (`STATUS\0PATH\0...`).
/// Fails closed on truncated or unexpected shapes instead of silently
/// dropping entries: a non-empty payload must be NUL-terminated, every
/// status must pair with a non-empty path, and the status code must be a
/// known `--name-status` letter. Rename/copy statuses (`R`/`C`) are rejected
/// because callers pass `--no-renames`, under which renames must appear as
/// `Added` + `Deleted` pairs.
fn parse_name_status_z(out: &str) -> Result<Vec<FileChange>, GitError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    // `-z` NUL-terminates every record; a missing terminator means the
    // producer was killed or the pipe was cut (partial/truncated output).
    if !out.ends_with('\0') {
        return Err(GitError::Command(
            "truncated git diff output: missing trailing NUL".to_string(),
        ));
    }
    let mut changes = Vec::new();
    let mut parts = out.split('\0');
    while let Some(status) = parts.next() {
        if status.is_empty() {
            // Trailing terminator from the final NUL.
            break;
        }
        let path = match parts.next() {
            Some(p) => p,
            None => {
                return Err(GitError::Command(
                    "truncated git diff output: status without path".to_string(),
                ));
            }
        };
        if path.is_empty() {
            return Err(GitError::Command(format!(
                "truncated git diff output: empty path for status '{status}'"
            )));
        }
        let code = status.chars().next().unwrap_or('\0');
        let st = match code {
            'A' => ChangeStatus::Added,
            'M' => ChangeStatus::Modified,
            'D' => ChangeStatus::Deleted,
            // Type-change / unmerged / etc. still mean the worktree content
            // differs from base; surface conservatively as Modified.
            'T' | 'U' | 'X' | 'B' => ChangeStatus::Modified,
            'R' | 'C' => {
                return Err(GitError::Command(format!(
                    "unexpected git diff status '{status}' with --no-renames"
                )));
            }
            _ => {
                return Err(GitError::Command(format!(
                    "unexpected git diff status '{status}'"
                )));
            }
        };
        changes.push(FileChange {
            path: path.to_string(),
            status: st,
        });
    }
    Ok(changes)
}

/// Compute the change list between `base` and `head` (default: worktree).
///
/// - `base` must resolve; otherwise [`GitError::UnknownBase`].
/// - Both `base` and `head` are pinned to commit SHAs up front and the diff
///   runs against those SHAs so ADR history, obligations, and content
///   comparison share one snapshot.
/// - `head=None` means the current worktree including staged changes
///   (`git diff <base-sha> --name-status -z`) plus untracked files (via
///   `git ls-files --others --exclude-standard -z`, reported as Added).
///   An untracked-listing failure is an error (fail-closed), never a silent
///   drop of new files.
/// - `head=Some(h)` is a commit-to-commit diff (`git diff <base-sha>
///   <head-sha>`). Because analysis still reads worktree files, `h` must
///   resolve to the same commit as the worktree `HEAD` (via
///   `git rev-parse HEAD`); a mismatch is [`GitError::HeadMismatch`].
pub fn compute_changes(
    root: &Path,
    base: Option<&str>,
    head: Option<&str>,
) -> Result<Vec<FileChange>, GitError> {
    let base = base.unwrap_or("HEAD");
    let base_sha = resolve_base(root, base)?;
    let head_sha: Option<String> = if let Some(h) = head {
        // Resolve head to fail closed as well.
        reject_flag_like(h)?;
        let out = git(root, &["rev-parse", "--verify", &format!("{h}^{{commit}}")])
            .map_err(|_| GitError::UnknownBase(h.to_string()))?;
        let sha = out.trim().to_string();
        if sha.is_empty() {
            return Err(GitError::UnknownBase(h.to_string()));
        }
        // Snapshot consistency: the analyzer reads worktree files, so a
        // pinned --head naming any other commit would check obligations and
        // history against the wrong snapshot. Fail closed.
        let worktree_out = git(root, &["rev-parse", "HEAD"])
            .map_err(|e| GitError::Command(format!("cannot determine worktree HEAD: {e}")))?;
        let worktree_sha = worktree_out.trim().to_string();
        if worktree_sha.is_empty() {
            return Err(GitError::Command(
                "git rev-parse HEAD produced empty output".to_string(),
            ));
        }
        if sha != worktree_sha {
            return Err(GitError::HeadMismatch(h.to_string(), worktree_sha));
        }
        Some(sha)
    } else {
        None
    };
    let mut owned: Vec<String> = vec![
        "diff".to_string(),
        "--name-status".to_string(),
        "-z".to_string(),
        "--no-renames".to_string(),
        base_sha,
    ];
    if let Some(sha) = &head_sha {
        owned.push(sha.clone());
    }
    let arg_refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    // Exit status is checked inside `git`; a killed process (non-zero exit
    // with partial stdout) surfaces as Err and never parses as normal.
    let out = git(root, &arg_refs)?;
    // Shape is validated inside; truncation is Err, never a silent break.
    let mut changes = parse_name_status_z(&out)?;
    // Worktree diffs (head=None) also surface untracked files as Added so
    // new documents cannot slip past change obligations. Fail-closed: an
    // untracked-listing failure is an error, never a silent drop.
    if head_sha.is_none() {
        let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        if !untracked.is_empty() && !untracked.ends_with('\0') {
            return Err(GitError::Command(
                "truncated git ls-files output: missing trailing NUL".to_string(),
            ));
        }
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

    /// Required-environment gate: missing git is a test FAILURE, never a
    /// silent pass (a test that cannot run must not count as green).
    fn require_git() {
        assert!(
            git_available(),
            "git is required for this test but was not found in PATH"
        );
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

    fn git_stdout(root: &Path, args: &[&str]) -> Option<String> {
        Command::new("git")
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

    fn commit_all(root: &Path, msg: &str) -> bool {
        git_run(root, &["add", "-A"])
            && git_run(
                root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@test",
                    "commit",
                    "-qm",
                    msg,
                ],
            )
    }

    #[test]
    fn unknown_base_fails_closed() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        let err = compute_changes(&root, Some("nonexistent-base-xyz"), None).unwrap_err();
        assert!(matches!(err, GitError::UnknownBase(_)));
    }

    #[test]
    fn untracked_files_are_reported_as_added() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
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
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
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

    #[test]
    fn head_matching_worktree_head_succeeds() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(2); }\n").unwrap();
        assert!(commit_all(&root, "second"));
        let head_sha = git_stdout(&root, &["rev-parse", "HEAD"]).unwrap();
        let changes = compute_changes(&root, Some("HEAD~1"), Some(head_sha.as_str())).unwrap();
        assert!(
            changes.iter().any(|c| c.path == "src/app.rs"),
            "expected src/app.rs in pinned range, got: {changes:?}"
        );
    }

    #[test]
    fn head_mismatching_worktree_head_fails_closed() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        // Worktree sits at the second commit; asking for the first commit as
        // --head names a different snapshot than the worktree files.
        std::fs::write(root.join("src/app.rs"), "fn main() { println!(2); }\n").unwrap();
        assert!(commit_all(&root, "second"));
        let first = git_stdout(&root, &["rev-parse", "HEAD~1"]).unwrap();
        let err = compute_changes(&root, Some("HEAD~1"), Some(first.as_str())).unwrap_err();
        match &err {
            GitError::HeadMismatch(requested, worktree) => {
                assert!(requested.contains(&first) || !requested.is_empty());
                assert!(!worktree.is_empty());
                let msg = format!("{err}");
                assert!(
                    msg.contains("checkout") && msg.contains("omit --head"),
                    "mismatch message must guide remediation, got: {msg}"
                );
            }
            other => panic!("expected HeadMismatch, got: {other:?}"),
        }
    }

    #[test]
    fn head_flag_like_is_rejected() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        let err = compute_changes(&root, Some("HEAD"), Some("--help")).unwrap_err();
        assert!(matches!(err, GitError::UnknownBase(_)));
    }

    #[test]
    fn name_status_parser_rejects_truncated_shapes() {
        // Empty is the only valid empty diff.
        assert!(parse_name_status_z("").unwrap().is_empty());
        // Well-formed single entries.
        let one = parse_name_status_z("M\0src/app.rs\0").unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].path, "src/app.rs");
        assert_eq!(one[0].status, ChangeStatus::Modified);
        // Missing trailing NUL => killed/truncated producer.
        assert!(parse_name_status_z("M\0src/app.rs").is_err());
        // Status without path.
        assert!(parse_name_status_z("A\0").is_err());
        assert!(parse_name_status_z("M\0\0").is_err());
        // Unknown status letter must not silently become Modified.
        assert!(parse_name_status_z("Z\0src/app.rs\0").is_err());
        // Rename statuses are rejected under --no-renames (callers expect
        // Added+Deleted pairs instead).
        assert!(parse_name_status_z("R100\0a\0b\0").is_err());
    }

    #[test]
    fn worktree_matrix_staged_unstaged_untracked_deleted() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        // Staged modification.
        std::fs::write(root.join("src/app.rs"), "fn main() { staged }\n").unwrap();
        assert!(git_run(&root, &["add", "src/app.rs"]));
        // Unstaged modification.
        std::fs::write(root.join("docs/guide.md"), "# Guide\n\nunstaged edit\n").unwrap();
        // Untracked file.
        std::fs::write(root.join("docs/extra.md"), "# Extra\n").unwrap();
        let changes = compute_changes(&root, Some("HEAD"), None).unwrap();
        assert!(
            changes.iter().any(|c| c.path == "src/app.rs"),
            "staged change missing: {changes:?}"
        );
        assert!(
            changes
                .iter()
                .any(|c| c.path == "docs/guide.md" && c.status == ChangeStatus::Modified),
            "unstaged modification missing: {changes:?}"
        );
        assert!(
            changes
                .iter()
                .any(|c| c.path == "docs/extra.md" && c.status == ChangeStatus::Added),
            "untracked file must be Added: {changes:?}"
        );
        // Staged deletion via `git rm -qf` (force: the file has local edits).
        assert!(git_run(&root, &["rm", "-qf", "docs/guide.md"]));
        let changes = compute_changes(&root, Some("HEAD"), None).unwrap();
        let del = changes
            .iter()
            .find(|c| c.path == "docs/guide.md")
            .unwrap_or_else(|| panic!("deleted docs/guide.md missing: {changes:?}"));
        assert_eq!(del.status, ChangeStatus::Deleted);
    }

    #[test]
    fn unstaged_deletion_is_reported_as_deleted() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        std::fs::remove_file(root.join("docs/guide.md")).unwrap();
        let changes = compute_changes(&root, Some("HEAD"), None).unwrap();
        let del = changes
            .iter()
            .find(|c| c.path == "docs/guide.md")
            .unwrap_or_else(|| panic!("unstaged deletion missing: {changes:?}"));
        assert_eq!(del.status, ChangeStatus::Deleted);
    }

    #[test]
    fn rename_under_no_renames_is_added_plus_deleted() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        assert!(git_run(&root, &["mv", "docs/guide.md", "docs/renamed.md"]));
        let changes = compute_changes(&root, Some("HEAD"), None).unwrap();
        assert!(
            changes
                .iter()
                .any(|c| c.path == "docs/renamed.md" && c.status == ChangeStatus::Added),
            "renamed destination must be Added: {changes:?}"
        );
        assert!(
            changes
                .iter()
                .any(|c| c.path == "docs/guide.md" && c.status == ChangeStatus::Deleted),
            "renamed source must be Deleted: {changes:?}"
        );
        assert!(
            !changes.iter().any(|c| c.status == ChangeStatus::Renamed),
            "no Renamed status expected with --no-renames: {changes:?}"
        );
    }

    #[test]
    fn contract_at_base_distinguishes_present_absent_unreadable() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        let contract = std::path::Path::new("documentation.contract.json");
        // The fixture commit has no contract file.
        assert_eq!(
            contract_at_base(&root, "HEAD", contract),
            BlobPresence::Absent
        );
        std::fs::write(root.join(contract), "{}").unwrap();
        assert!(commit_all(&root, "add contract"));
        let sha = git_stdout(&root, &["rev-parse", "HEAD"]).unwrap();
        assert_eq!(
            contract_at_base(&root, &sha, contract),
            BlobPresence::Present
        );
        // No repository: a git failure is Unreadable, never Absent (which
        // would falsely claim first introduction).
        let non_repo = tempfile::tempdir().unwrap();
        assert_eq!(
            contract_at_base(non_repo.path(), &sha, contract),
            BlobPresence::Unreadable
        );
    }

    #[test]
    fn non_repo_root_fails_closed() {
        require_git();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // No `git init`: both the base resolution and the untracked listing
        // would fail; the result must be Err, never an empty silent pass.
        let err = compute_changes(&root, Some("HEAD"), None).unwrap_err();
        let msg = format!("{err}");
        assert!(!msg.is_empty());
    }

    // R7-b RED: `git show` buffers the whole blob before the size cap.
    // The pre-check (`git cat-file -s <sha>:<path>` vs
    // MAX_DOCUMENT_BYTES) must skip the fetch when over cap, so
    // show_blob returns None (fail-closed DOC102 downstream) without
    // ever buffering the bytes. Pre-fix this returns Some(huge).
    #[test]
    fn show_blob_skips_fetch_when_over_cap() {
        require_git();
        let (_dir, root) = init_repo_with_commit().expect("test git repo setup must succeed");
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(root.join("docs/guide.md")).unwrap();
            f.write_all(b"# Guide\n\nhello world").unwrap();
            let pad = vec![b' '; 64 * 1024];
            for _ in 0..33 {
                f.write_all(&pad).unwrap();
            }
            f.write_all(b"\n").unwrap();
        }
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
                "oversize",
            ],
        ));
        // Sanity: the committed blob really is over guard.
        let size_out = git_stdout(&root, &["cat-file", "-s", "HEAD:docs/guide.md"])
            .expect("cat-file -s must succeed");
        let size: u64 = size_out.parse().expect("size must parse");
        assert!(
            size > crate::discovery::MAX_DOCUMENT_BYTES,
            "fixture blob must exceed guard, got {size}"
        );
        assert!(
            show_blob(&root, "HEAD", "docs/guide.md").is_none(),
            "over-cap blob must be skipped, never buffered"
        );
    }
}
