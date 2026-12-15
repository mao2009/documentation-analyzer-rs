//! File discovery: glob-based classification with safety guards.
//!
//! - Symlinks are never followed (neither root nor entries).
//! - A symlink whose rel path classifies into a documentType is returned
//!   as a classified entry (never followed): the read path
//!   ([`read_document_text`]) refuses symlinks, so analysis fails closed
//!   with DOC006 ("refused to follow symlink" wording). DOC006 rather
//!   than DOC010 because no new diagnostic ID is allowed and the existing
//!   refusal already carries symlink wording; DOC010 stays reserved for
//!   real unclassified documents. Symlinks outside every documentType
//!   keep the historical skip behavior (out of scope, avoids noise).
//! - A symlink that itself classifies to nothing but sits where a
//!   classified directory is expected (R9-a: some `documentTypes[].paths`
//!   pattern lives strictly under the symlink's rel, e.g. `docs/api`
//!   replaced by a link while `docs/api/*.md` is classified) is returned
//!   as a classified entry of the first expecting type, so the read path
//!   fails closed with the same DOC006 refusal instead of letting the
//!   hidden documents vanish silently. This is a pure string-prefix
//!   check on the pattern text (`pattern.starts_with(rel + "/")`); it
//!   never evaluates glob semantics, never follows the link, and never
//!   reads outside content.
//! - Absolute patterns, `..`, and escapes outside `root` are rejected.
//! - Classification is first-match-wins over `documentTypes` order.
//! - Non-UTF-8 paths are disambiguated deterministically (FNV-1a suffix).
//! - Path separators are only normalized on Windows; on Unix a backslash
//!   is a valid filename byte and is preserved.
//!
//! Known limits: Windows directory junctions/reparse points may not
//! report as symlinks (platform `std` behavior) and are then handled as
//! plain entries; TOCTOU swaps between discovery and reading (a file
//! replaced by a symlink mid-run) still fail closed because the read
//! path re-checks `symlink_metadata` at open time. The R9-a ancestor
//! check is literal-text only: a symlink nested *inside* a classified
//! tree (e.g. `docs/api/sub` with only `docs/api/*.md` classified) or
//! under a recursive `**` pattern matches no pattern by string prefix
//! and stays skipped in worktree-only mode; `--base` diffs still catch
//! those deletions via DOC108.

use std::path::{Path, PathBuf};

use documentation_contract::Contract;

/// Refuse to read documents larger than this (2 MiB). The size is
/// pre-checked via `symlink_metadata` and the actual read is capped, so a
/// file that lies about its size still cannot exhaust memory.
pub const MAX_DOCUMENT_BYTES: u64 = 2 * 1024 * 1024;

/// Prefix length probed for binary content. The read buffer is already
/// capped at [`MAX_DOCUMENT_BYTES`] + 1, so the NUL scan covers the whole
/// buffered content (a superset of this first-chunk probe).
pub const BINARY_PROBE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub rel: String,
    pub document_type: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("unsafe pattern '{0}': absolute paths and '..' are forbidden")]
    UnsafePattern(String),
    #[error("walk error: {0}")]
    Walk(String),
}

/// Outcome of reading one document file. Every unanalyzable case is an
/// explicit variant (fail-closed); nothing is silently skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentReadOutcome {
    /// Valid UTF-8 text, within the size guard.
    Text(String),
    /// I/O failure (unreadable, vanished, symlink smuggled past discovery).
    Io(String),
    /// Bytes are present but are not a text document (binary NUL content
    /// or invalid UTF-8). Callers must report a DOC006-class error.
    NotText { reason: String },
    /// Over the size guard. `actual` is the metadata size when known,
    /// otherwise the capped probe length. Callers must report DOC401.
    TooLarge { actual: Option<u64> },
}

/// Read a document with pre-checks: symlink refusal, non-regular-file
/// refusal, metadata size pre-check, capped read, binary (NUL) probe,
/// then UTF-8 validation.
pub fn read_document_text(path: &Path) -> DocumentReadOutcome {
    let meta_size: Option<u64> = match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return DocumentReadOutcome::Io("refused to follow symlink".to_string());
            }
            // R11: refuse every non-regular file (FIFO, socket, device,
            // directory) via this metadata gate, BEFORE any open.
            // Opening a FIFO for reading blocks forever; the type check
            // runs first so such paths fail closed here and never block.
            // Metadata failure itself fails closed immediately (R11-a):
            // falling through to open() would let a path whose metadata
            // vanished attempt a blocking open.
            if !m.file_type().is_file() {
                return DocumentReadOutcome::Io("refused to read non-regular file".to_string());
            }
            if m.len() > MAX_DOCUMENT_BYTES {
                return DocumentReadOutcome::TooLarge {
                    actual: Some(m.len()),
                };
            }
            Some(m.len())
        }
        // Metadata failure is fail-closed immediately (R11-a): falling
        // through to open() would let a path whose metadata vanished
        // attempt a blocking open (e.g. a FIFO swapped in between the
        // calls). The concrete I/O error is returned, never a skip.
        Err(e) => return DocumentReadOutcome::Io(e.to_string()),
    };
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return DocumentReadOutcome::Io(e.to_string()),
    };
    // Cap the read so a file that lied about its size (sparse, racing,
    // /proc-style) still cannot OOM: at most MAX + 1 bytes are buffered.
    let mut buf = Vec::new();
    let read_result = {
        use std::io::Read as _;
        file.take(MAX_DOCUMENT_BYTES + 1).read_to_end(&mut buf)
    };
    if let Err(e) = read_result {
        return DocumentReadOutcome::Io(e.to_string());
    }
    if buf.len() as u64 > MAX_DOCUMENT_BYTES {
        return DocumentReadOutcome::TooLarge {
            actual: meta_size.or(Some(buf.len() as u64)),
        };
    }
    // Binary probe: any NUL byte means "not a text document", even when the
    // bytes are otherwise valid UTF-8 (which would parse as garbage).
    if buf.contains(&0u8) {
        return DocumentReadOutcome::NotText {
            reason: "binary content detected (NUL byte)".to_string(),
        };
    }
    match String::from_utf8(buf) {
        Ok(text) => DocumentReadOutcome::Text(text),
        Err(_) => DocumentReadOutcome::NotText {
            reason: "invalid UTF-8".to_string(),
        },
    }
}

/// Validate already-fetched bytes (e.g. a `git show` blob) with the SAME
/// guards as [`read_document_text`]: size cap, binary (NUL) probe, then
/// UTF-8 validation. Lets callers that fetch content out-of-band (base
/// blobs) reuse the read path instead of trusting raw bytes.
/// Failure cases mirror [`read_document_text`]: over-guard bytes are
/// [`DocumentReadOutcome::TooLarge`], NUL/invalid-UTF-8 bytes are
/// [`DocumentReadOutcome::NotText`].
pub fn document_text_from_bytes(bytes: &[u8]) -> DocumentReadOutcome {
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return DocumentReadOutcome::TooLarge {
            actual: Some(bytes.len() as u64),
        };
    }
    // Binary probe: any NUL byte means "not a text document", even when
    // the bytes are otherwise valid UTF-8 (which would parse as garbage).
    if bytes.contains(&0u8) {
        return DocumentReadOutcome::NotText {
            reason: "binary content detected (NUL byte)".to_string(),
        };
    }
    match String::from_utf8(bytes.to_vec()) {
        Ok(text) => DocumentReadOutcome::Text(text),
        Err(_) => DocumentReadOutcome::NotText {
            reason: "invalid UTF-8".to_string(),
        },
    }
}

/// Metadata-only size pre-check for unclassified files (Lane A).
/// Returns `Some(len)` only when `symlink_metadata` confirms the file
/// exceeds [`MAX_DOCUMENT_BYTES`]. Never opens or reads content, so a
/// huge non-document blob reports DOC401 without a content probe; an
/// unknown size (missing metadata, races) yields `None` and the caller
/// lists the file without a diagnostic instead of touching its bytes.
/// Symlinks are never followed here either (`symlink_metadata` reports
/// the link itself, whose length cannot exceed the guard).
pub fn unclassified_size_over_guard(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    (meta.len() > MAX_DOCUMENT_BYTES).then_some(meta.len())
}

/// FNV-1a (64-bit) over raw bytes. Inline (no dependency) and deterministic
/// across runs (unlike `DefaultHasher`, whose keys are random per process).
pub fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Raw bytes of a relative path for hashing. Unix paths are byte strings;
/// elsewhere the UTF-16 units are hashed little-endian (deterministic).
fn original_path_bytes(rel: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        rel.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::ffi::OsStrExt as _;
        let mut out = Vec::new();
        for unit in rel.as_os_str().encode_wide() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

/// Display/key string for a root-relative path.
///
/// - Separators are normalized to `/` on Windows only; on Unix a
///   backslash is an ordinary filename byte and is preserved.
/// - When the path is not valid Unicode, `to_string_lossy` would collapse
///   distinct paths to one `�`-containing string. In that case a
///   deterministic FNV-1a suffix over the original bytes is appended so
///   distinct files stay distinct across runs.
pub fn display_rel(rel: &Path) -> String {
    let lossy = rel.to_string_lossy();
    let mut normalized = lossy.into_owned();
    if cfg!(windows) {
        normalized = normalized.replace('\\', "/");
    }
    if normalized.contains('�') {
        let hash = fnv1a_hex(&original_path_bytes(rel));
        normalized.push('#');
        normalized.push_str(&hash);
    }
    normalized
}

pub fn discover_files(root: &Path, contract: &Contract) -> anyhow::Result<Vec<DiscoveredFile>> {
    // A symlinked root is never followed: fail closed with an error
    // (surfaces as a process error, exit 2) instead of reporting an
    // empty tree as clean. There is no diagnostics channel here by
    // design; discovery errors abort analysis like unsafe patterns do.
    if std::fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(DiscoveryError::Walk("refused to follow symlinked root".to_string()).into());
    }
    let mut out = Vec::new();
    // Never descend into .git / target. filter_entry is chained directly
    // so the iterator type stays consistent; it prunes matching directories
    // at every depth.
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target"
        });
    for entry in walker {
        let entry = entry.map_err(|e| DiscoveryError::Walk(e.to_string()))?;
        // R9: symlinks are never followed, and never silently dropped
        // when in scope. walkdir (follow_links(false)) yields symlinks
        // themselves -- including dangling links, for which
        // symlink_metadata works fine -- so classify the rel path exactly
        // like a regular file: an in-scope symlink is returned as a
        // classified entry and the read path fails closed on it (DOC006
        // "refused to follow symlink"); an out-of-scope symlink keeps
        // the historical skip. R9-a: a symlinked parent dir hiding
        // classified docs yields only the link itself from walkdir (a
        // symlinked dir is never descended), and its bare rel (e.g.
        // `docs/api`) classifies to nothing -- so without a further check
        // the hidden documents would vanish silently. When the rel sits
        // where a classified directory is expected (a `paths` pattern
        // lives strictly under it), return the link as a classified
        // entry of the first expecting type: the read path refuses it
        // with the same DOC006, fail-closed, still never following it.
        if entry.file_type().is_symlink() {
            let rel_path = entry
                .path()
                .strip_prefix(root)
                .map_err(|e| DiscoveryError::Walk(e.to_string()))?;
            let rel = display_rel(rel_path);
            if rel.is_empty() {
                continue;
            }
            if let Some(doc_type) = classify(&rel, contract)? {
                out.push(DiscoveredFile {
                    path: entry.path().to_path_buf(),
                    rel,
                    document_type: Some(doc_type),
                });
            } else if let Some(doc_type) = expecting_document_type(&rel, contract)? {
                out.push(DiscoveredFile {
                    path: entry.path().to_path_buf(),
                    rel,
                    document_type: Some(doc_type),
                });
            }
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel_path = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| DiscoveryError::Walk(e.to_string()))?;
        let rel = display_rel(rel_path);
        if rel.is_empty() {
            continue;
        }
        let doc_type = classify(&rel, contract)?;
        out.push(DiscoveredFile {
            path: entry.path().to_path_buf(),
            rel,
            document_type: doc_type,
        });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn matches_any(patterns: &[String], rel: &str) -> anyhow::Result<bool> {
    for p in patterns {
        if p.starts_with('/') || Path::new(p).is_absolute() || p.contains("..") {
            return Err(DiscoveryError::UnsafePattern(p.clone()).into());
        }
        let pat = glob::Pattern::new(p).map_err(|e| anyhow::anyhow!("invalid glob '{p}': {e}"))?;
        if pat.matches_with(
            rel,
            glob::MatchOptions {
                case_sensitive: true,
                require_literal_separator: true,
                require_literal_leading_dot: false,
            },
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Real classification shared with change-obligation checks (R8):
/// first-match-wins over `documentTypes` order, honoring each type's
/// `exclude`. `pub(crate)` so `change.rs` reuses this exact evaluation
/// instead of a paths-only approximation that ignores exclude/order.
pub(crate) fn classify(rel: &str, contract: &Contract) -> anyhow::Result<Option<String>> {
    for dt in &contract.document_types {
        if matches_any(&dt.paths, rel)? && !matches_any(&dt.exclude, rel)? {
            return Ok(Some(dt.name.clone()));
        }
    }
    Ok(None)
}

/// R9-a: the first documentType that expects documents *under* `rel`.
///
/// `rel` is a symlink that [`classify`] already rejected (nothing or an
/// exclusion). When a `documentTypes[].paths` pattern lives strictly
/// under `rel` (`pattern.starts_with(rel + "/")`), `rel` is where a
/// classified directory is expected -- typically a whole classified dir
/// (e.g. `docs/api` for `docs/api/*.md`) replaced by a symlink -- so the
/// caller returns the link as a classified entry and the read path fails
/// closed (DOC006 symlink refusal) instead of dropping hidden docs
/// silently. First-match-wins over `documentTypes` order, like
/// [`classify`]. Pure string-prefix comparison on the pattern text: no
/// glob semantics are evaluated, the link is never followed, and nothing
/// outside `root` is read.
///
/// An exact `paths` hit for `rel` itself means discovery already spoke:
/// [`classify`] returned `None`, so the hit can only be an exclusion,
/// and excluded paths stay out of scope (returns `None`). Patterns that
/// merely pass *through* `rel` without a strict string prefix (nested
/// mid-tree links, recursive `**` globs) are not detected; those stay
/// skipped here and remain covered by DOC108 under `--base` diffs.
fn expecting_document_type(rel: &str, contract: &Contract) -> anyhow::Result<Option<String>> {
    let prefix = format!("{rel}/");
    for dt in &contract.document_types {
        // Exact pattern hit + classify None == excluded: stay silent.
        if matches_any(&dt.paths, rel)? {
            return Ok(None);
        }
        if dt.paths.iter().any(|p| p.starts_with(&prefix)) {
            return Ok(Some(dt.name.clone()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnalyzeOptions, Severity};

    fn spec_contract() -> Contract {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "spec",
                "paths": ["docs/*.md"],
                "requiredSections": [],
                "bannedPlaceholders": []
            }]
        }))
        .unwrap()
    }

    fn write_bytes(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn analyze_docs(
        files: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, crate::AnalysisResult, Contract) {
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        documentation_contract::validate_contract(&contract).unwrap();
        for (rel, bytes) in files {
            write_bytes(dir.path(), rel, bytes);
        }
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        (dir, result, contract)
    }

    #[test]
    fn rejects_parent_patterns() {
        let err = matches_any(&["../x/*.md".to_string()], "a/b.md").unwrap_err();
        assert!(err.to_string().contains("unsafe"));
    }

    // H5(a): invalid-UTF-8 .md is an explicit deterministic DOC006 error,
    // never a silent pass and never a panic.
    #[test]
    fn invalid_utf8_is_doc006_not_text() {
        let (_dir, result, _) = analyze_docs(&[("docs/bad.md", b"# T\xff\xfe\n")]);
        assert!(
            !result.documents.iter().any(|d| d.rel == "docs/bad.md"),
            "unreadable file must not appear as a parsed document"
        );
        let diag = result
            .diagnostics
            .iter()
            .find(|d| d.id == "DOC006" && d.path == "docs/bad.md")
            .expect("expected DOC006 for invalid UTF-8");
        assert_eq!(diag.severity, Severity::Error);
        assert!(
            diag.message.contains("not a text document"),
            "deterministic message, got: {}",
            diag.message
        );
    }

    // H5(b): NUL-containing but valid-UTF-8 .md must not parse as garbage.
    #[test]
    fn nul_content_is_doc006_not_text() {
        let (_dir, result, _) = analyze_docs(&[("docs/nul.md", b"# Title\x00garbage\n\nbody\n")]);
        assert!(
            !result.documents.iter().any(|d| d.rel == "docs/nul.md"),
            "binary file must not appear as a parsed document"
        );
        let diag = result
            .diagnostics
            .iter()
            .find(|d| d.id == "DOC006" && d.path == "docs/nul.md")
            .expect("expected DOC006 for NUL content");
        assert_eq!(diag.severity, Severity::Error);
        assert!(diag.message.contains("not a text document"));
    }

    // H5(c): oversized files are refused via pre-check + capped read.
    #[test]
    fn oversize_prefers_doc401_without_full_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docs/big.md");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Build a >2MiB body on disk without holding two copies in memory.
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&path).unwrap();
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..33 {
                f.write_all(&chunk).unwrap();
            }
        }
        match read_document_text(&path) {
            DocumentReadOutcome::TooLarge { actual } => {
                assert!(actual.unwrap_or(0) > MAX_DOCUMENT_BYTES);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // End-to-end: DOC401, fail-closed, never parsed.
        let contract = spec_contract();
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC401" && d.path == "docs/big.md"),
            "expected DOC401, got: {:?}",
            result.diagnostics
        );
        assert!(!result.documents.iter().any(|d| d.rel == "docs/big.md"));
    }

    // H5(c) boundary: exactly MAX bytes still reads (guard is strict >).
    #[test]
    fn exactly_at_limit_still_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docs/edge.md");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&path).unwrap();
            let remaining = MAX_DOCUMENT_BYTES as usize;
            let chunk = vec![b'a'; 64 * 1024];
            let mut left = remaining;
            while left > 0 {
                let n = left.min(chunk.len());
                f.write_all(&chunk[..n]).unwrap();
                left -= n;
            }
        }
        assert!(
            matches!(read_document_text(&path), DocumentReadOutcome::Text(_)),
            "exactly-MAX file must not be refused"
        );
    }

    // H5(d): lossy collisions are deterministically disambiguated (FNV-1a).
    #[test]
    fn fnv1a_is_deterministic_and_sensitive() {
        assert_eq!(fnv1a_hex(b"abc"), fnv1a_hex(b"abc"));
        assert_ne!(fnv1a_hex(b"abc"), fnv1a_hex(b"abd"));
        assert_eq!(fnv1a_hex(b"").len(), 16);
    }

    // Linux-only: APFS (macOS) and Windows cannot represent non-UTF-8
    // names at all, so the collision path is unreachable there; the pure
    // FNV-1a unit test above runs on every platform.
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_paths_do_not_collide() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        // Two distinct non-UTF-8 names that lossy-map to the same string.
        let a = OsString::from_vec(b"docs/a\xff.md".to_vec());
        let b = OsString::from_vec(b"docs/a\xfe.md".to_vec());
        std::fs::write(dir.path().join(&a), b"# A\n").unwrap();
        std::fs::write(dir.path().join(&b), b"# B\n").unwrap();
        let contract = spec_contract();
        let files = discover_files(dir.path(), &contract).unwrap();
        let rels: Vec<&str> = files
            .iter()
            .filter(|f| f.rel.starts_with("docs/a"))
            .map(|f| f.rel.as_str())
            .collect();
        assert_eq!(rels.len(), 2, "both files must be discovered: {rels:?}");
        assert_ne!(rels[0], rels[1], "lossy collision must be disambiguated");
        assert!(
            rels.iter().all(|r| r.contains('�') && r.contains('#')),
            "disambiguated rels carry marker + hash: {rels:?}"
        );
        // Determinism across runs.
        let again = discover_files(dir.path(), &contract).unwrap();
        assert_eq!(
            files.iter().map(|f| &f.rel).collect::<Vec<_>>(),
            again.iter().map(|f| &f.rel).collect::<Vec<_>>()
        );
    }

    // H5(e): on Unix a backslash is a filename byte, not a separator.
    #[test]
    fn backslash_preserved_on_unix() {
        let rel = display_rel(Path::new("docs/a\\b.md"));
        if cfg!(windows) {
            assert_eq!(rel, "docs/a/b.md");
        } else {
            assert_eq!(rel, "docs/a\\b.md", "backslash must not be rewritten");
        }
        // End-to-end: on unix the file keeps one path segment, so
        // docs/*.md (which requires no nested separator) does not match
        // and no phantom nested path appears. On Windows a backslash IS a
        // separator, so the same name is genuinely nested docs/a/b.md.
        let (_dir, result, _) = analyze_docs(&[("docs/a\\b.md", b"# T\n")]);
        let rels: Vec<&str> = result.documents.iter().map(|d| d.rel.as_str()).collect();
        if cfg!(windows) {
            assert_eq!(
                rels,
                vec!["docs/a/b.md"],
                "backslash is a separator on Windows: {rels:?}"
            );
        } else {
            assert!(
                !rels.contains(&"docs/a/b.md"),
                "backslash file must not be re-pathed: {rels:?}"
            );
        }
    }

    // R9: an in-scope symlink (rel classifies into a documentType) is
    // returned as a classified entry, never followed. The read path
    // refuses symlinks, so analyze() fails closed with DOC006 carrying
    // "refused to follow symlink" wording (DOC006, not DOC010: no new
    // IDs are allowed and DOC010 stays for real unclassified docs).
    #[cfg(unix)]
    #[test]
    fn symlink_at_classified_path_fails_closed() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        symlink("/etc/hostname", dir.path().join("docs/evil.md")).unwrap();
        let contract = spec_contract();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(files.iter().any(|f| f.rel == "docs/real.md"));
        let evil = files
            .iter()
            .find(|f| f.rel == "docs/evil.md")
            .expect("in-scope symlink must be returned as an entry");
        assert_eq!(
            evil.document_type.as_deref(),
            Some("spec"),
            "in-scope symlink classifies like the path it sits at"
        );
        // End-to-end: never followed, never parsed; DOC006 error instead.
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(!result.documents.iter().any(|d| d.rel.contains("evil")));
        let diag = result
            .diagnostics
            .iter()
            .find(|d| d.id == "DOC006" && d.path == "docs/evil.md")
            .expect("expected DOC006 for classified symlink");
        assert_eq!(diag.severity, Severity::Error);
        assert!(
            diag.message.contains("refused to follow symlink"),
            "symlink wording required, got: {}",
            diag.message
        );
    }

    // R9: an out-of-scope symlink (rel matches no documentType) keeps the
    // historical skip: silent, never followed, never diagnosed.
    #[cfg(unix)]
    #[test]
    fn symlink_out_of_scope_stays_skipped() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        symlink("/etc/hostname", dir.path().join("assets/evil.bin")).unwrap();
        let contract = spec_contract();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(files.iter().any(|f| f.rel == "docs/real.md"));
        assert!(!files.iter().any(|f| f.rel.contains("evil")));
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(!result.documents.iter().any(|d| d.rel.contains("evil")));
        assert!(
            !result.diagnostics.iter().any(|d| d.path.contains("evil")),
            "out-of-scope symlinks stay silent, got: {:?}",
            result.diagnostics
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_dir_is_not_descended() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        write_bytes(outside.path(), "secret.md", b"# Secret\n");
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        symlink(outside.path(), dir.path().join("docs/linkdir")).unwrap();
        let contract = spec_contract();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(!files.iter().any(|f| f.rel.contains("secret")));
        // Out-of-scope dir symlink: analyze stays silent too.
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.path.contains("linkdir")),
            "out-of-scope dir symlink stays silent, got: {:?}",
            result.diagnostics
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_root_fails_closed() {
        // R9: a symlinked root is never read as an empty (clean) tree.
        // discover_files returns Err, which analyze() propagates (process
        // error, exit 2) instead of Ok with zero documents.
        use std::os::unix::fs::symlink;
        let target = tempfile::tempdir().unwrap();
        write_bytes(target.path(), "docs/real.md", b"# Real\n");
        let holder = tempfile::tempdir().unwrap();
        let root_link = holder.path().join("rootlink");
        symlink(target.path(), &root_link).unwrap();
        let contract = spec_contract();
        let err = discover_files(&root_link, &contract).unwrap_err();
        assert!(
            err.to_string().contains("symlinked root"),
            "expected symlinked-root refusal, got: {err}"
        );
        assert!(
            crate::analyze(&root_link, &contract, &AnalyzeOptions::default()).is_err(),
            "analyze() on a symlinked root must fail, never Ok-empty"
        );
    }

    // R9: dangling links are handled: walkdir still yields them and
    // symlink_metadata works on dangling links, so an in-scope dangling
    // symlink is a classified entry that fails closed (DOC006) instead
    // of vanishing silently; an out-of-scope one stays skipped.
    #[cfg(unix)]
    #[test]
    fn dangling_symlink_at_classified_path_fails_closed() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        symlink(
            dir.path().join("docs/no-such-target.md"),
            dir.path().join("docs/dangling.md"),
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        symlink(
            dir.path().join("assets/no-such-target.bin"),
            dir.path().join("assets/dangling.bin"),
        )
        .unwrap();
        let contract = spec_contract();
        let files = discover_files(dir.path(), &contract).unwrap();
        let dangling = files
            .iter()
            .find(|f| f.rel == "docs/dangling.md")
            .expect("in-scope dangling symlink must be returned as an entry");
        assert_eq!(dangling.document_type.as_deref(), Some("spec"));
        assert!(!files.iter().any(|f| f.rel.contains("assets/dangling")));
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(!result.documents.iter().any(|d| d.rel.contains("dangling")));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "docs/dangling.md"),
            "in-scope dangling symlink must be DOC006, got: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.path.contains("assets/dangling")),
            "out-of-scope dangling links stay silent, got: {:?}",
            result.diagnostics
        );
    }

    // R9-a: a symlinked parent dir hiding classified docs (walkdir never
    // descends into it, so only the bare link rel is seen) is returned
    // as a classified entry of the first expecting type and fails closed
    // with DOC006 -- never followed, never parsed, never silent.
    #[cfg(unix)]
    #[test]
    fn parent_dir_symlink_hiding_classified_docs_fails_closed() {
        use std::os::unix::fs::symlink;
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "api", "paths": ["docs/api/*.md"]}]
        }))
        .unwrap();
        let outside = tempfile::tempdir().unwrap();
        write_bytes(outside.path(), "evil.md", b"# Smuggled\n");
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        symlink(outside.path(), dir.path().join("docs/api")).unwrap();
        let files = discover_files(dir.path(), &contract).unwrap();
        let link = files
            .iter()
            .find(|f| f.rel == "docs/api")
            .expect("dir symlink where classified docs are expected must be an entry");
        assert_eq!(link.document_type.as_deref(), Some("api"));
        // End-to-end: outside content is never read; DOC006 names the link.
        let result =
            crate::analyze(dir.path(), &contract, &crate::AnalyzeOptions::default()).unwrap();
        assert!(
            !result.documents.iter().any(|d| d.rel.contains("evil")),
            "outside content must never be parsed: {:?}",
            result.documents
        );
        let diag = result
            .diagnostics
            .iter()
            .find(|d| d.id == "DOC006" && d.path == "docs/api")
            .expect("expected DOC006 for the hiding dir symlink");
        assert_eq!(diag.severity, crate::Severity::Error);
        assert!(
            diag.message.contains("refused to follow symlink"),
            "symlink wording required, got: {}",
            diag.message
        );
        assert_eq!(diag.document_type.as_deref(), Some("api"));
    }

    // R9-a: a dangling link where a classified dir is expected is equally
    // fail-closed (the link target type is never probed -- following it
    // even for metadata is forbidden -- so dangling and live links share
    // the DOC006 path).
    #[cfg(unix)]
    #[test]
    fn dangling_parent_dir_symlink_fails_closed() {
        use std::os::unix::fs::symlink;
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "api", "paths": ["docs/api/*.md"]}]
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        symlink(
            dir.path().join("docs/no-such-dir"),
            dir.path().join("docs/api"),
        )
        .unwrap();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert_eq!(
            files
                .iter()
                .find(|f| f.rel == "docs/api")
                .expect("dangling dir symlink must be an entry")
                .document_type
                .as_deref(),
            Some("api")
        );
        let result =
            crate::analyze(dir.path(), &contract, &crate::AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "docs/api"),
            "dangling dir symlink must be DOC006, got: {:?}",
            result.diagnostics
        );
    }

    // R9-a: a dir symlink with no classified pattern beneath it keeps the
    // historical skip (out of scope, avoids noise).
    #[cfg(unix)]
    #[test]
    fn parent_dir_symlink_out_of_scope_stays_skipped() {
        use std::os::unix::fs::symlink;
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "api", "paths": ["docs/api/*.md"]}]
        }))
        .unwrap();
        let outside = tempfile::tempdir().unwrap();
        write_bytes(outside.path(), "evil.md", b"# Smuggled\n");
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/api/real.md", b"# Real\n");
        symlink(outside.path(), dir.path().join("shared")).unwrap();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(files.iter().any(|f| f.rel == "docs/api/real.md"));
        assert!(!files.iter().any(|f| f.rel.contains("shared")));
        let result =
            crate::analyze(dir.path(), &contract, &crate::AnalyzeOptions::default()).unwrap();
        assert!(
            !result.diagnostics.iter().any(|d| d.path.contains("shared")),
            "out-of-scope dir symlink stays silent, got: {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.is_empty(),
            "unrelated dir link must not add noise, got: {:?}",
            result.diagnostics
        );
    }

    // R9-a preserves exclude semantics: a rel the contract explicitly
    // excludes stays out of scope even though a pattern names it.
    #[cfg(unix)]
    #[test]
    fn excluded_rel_symlink_stays_silent() {
        use std::os::unix::fs::symlink;
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "api",
                "paths": ["docs/api"],
                "exclude": ["docs/api"]
            }]
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        symlink("/etc/hostname", dir.path().join("docs/api")).unwrap();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(
            !files.iter().any(|f| f.rel == "docs/api"),
            "excluded rel must not become an entry: {:?}",
            files.iter().map(|f| &f.rel).collect::<Vec<_>>()
        );
    }

    // R9-a follows first-match-wins over documentTypes order, like classify.
    #[cfg(unix)]
    #[test]
    fn first_expecting_type_wins_for_dir_symlink() {
        use std::os::unix::fs::symlink;
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [
                {"name": "first", "paths": ["docs/api/*.md"]},
                {"name": "second", "paths": ["docs/api/*.md"]}
            ]
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        symlink("/etc/hostname", dir.path().join("docs/api")).unwrap();
        let files = discover_files(dir.path(), &contract).unwrap();
        assert_eq!(
            files
                .iter()
                .find(|f| f.rel == "docs/api")
                .expect("dir symlink must be an entry")
                .document_type
                .as_deref(),
            Some("first")
        );
    }

    // M6: .git / target are pruned at every depth; contract exclude still
    // classifies as untyped (DOC010 for stray docs keeps working).
    #[test]
    fn git_and_target_dirs_are_pruned() {
        let contract = spec_contract();
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        write_bytes(dir.path(), "target/evil.md", b"# Evil\n");
        write_bytes(dir.path(), ".git/evil.md", b"# Evil\n");
        write_bytes(dir.path(), "docs/target/nested.md", b"# Nested\n");
        let files = discover_files(dir.path(), &contract).unwrap();
        assert!(files.iter().any(|f| f.rel == "docs/real.md"));
        assert!(!files.iter().any(|f| f.rel.contains("evil")));
        assert!(
            !files.iter().any(|f| f.rel == "docs/target/nested.md"),
            "target/ pruned at depth too: {:?}",
            files.iter().map(|f| &f.rel).collect::<Vec<_>>()
        );
    }

    #[test]
    fn contract_exclude_yields_untyped() {
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "spec",
                "paths": ["docs/*.md"],
                "exclude": ["docs/draft-*.md"],
                "requiredSections": [],
                "bannedPlaceholders": []
            }]
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "docs/keep.md", b"# Keep\n");
        write_bytes(dir.path(), "docs/draft-x.md", b"# Draft\n");
        let mut files = discover_files(dir.path(), &contract).unwrap();
        files.sort_by(|a, b| a.rel.cmp(&b.rel));
        let keep = files.iter().find(|f| f.rel == "docs/keep.md").unwrap();
        assert_eq!(keep.document_type.as_deref(), Some("spec"));
        let draft = files.iter().find(|f| f.rel == "docs/draft-x.md").unwrap();
        assert_eq!(draft.document_type, None, "excluded file stays untyped");
    }

    // M6 regression: unclassified markdown under docs/ is still DOC010.
    #[test]
    fn doc010_regression_for_stray_docs() {
        // NOTE: spec_contract covers docs/*.md, so use an adr-only contract
        // under which docs/stray.md is genuinely unclassified.
        let dir = tempfile::tempdir().unwrap();
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "adr", "paths": ["docs/adr/*.md"]}]
        }))
        .unwrap();
        write_bytes(dir.path(), "docs/stray.md", b"# Stray\n");
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC010" && d.severity == Severity::Error),
            "DOC010 must keep firing, got: {:?}",
            result.diagnostics
        );
        // And .git/target noise never produces DOC010.
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        write_bytes(dir.path(), "target/noise.md", b"# Noise\n");
        let result2 = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            !result2
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC010" && d.path.contains("target")),
            "pruned dirs must not emit DOC010: {:?}",
            result2.diagnostics
        );
    }

    // Lane A: a present-but-unclassified PNG must not emit DOC006. The
    // file stays listed (rel + path) for DOC010/DOC401-size purposes,
    // but its bytes are never read or parsed.
    #[test]
    fn unclassified_png_emits_no_doc006() {
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        // Minimal PNG: signature + IHDR chunk always contain NUL bytes,
        // which the old read-everything path reported as DOC006.
        let png: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xde,
        ];
        write_bytes(dir.path(), "assets/logo.png", png);
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.path == "assets/logo.png"),
            "unclassified PNG must be silent, got: {:?}",
            result.diagnostics
        );
        let listed = result
            .documents
            .iter()
            .find(|d| d.rel == "assets/logo.png")
            .expect("unclassified file must stay listed");
        assert_eq!(listed.document_type, None);
        assert!(
            listed.parsed.sections.is_empty() && listed.parsed.links.is_empty(),
            "unclassified listing must carry no parsed content"
        );
    }

    // Lane A: a small binary blob must not produce a parse error (no
    // DOC006) and is under budget so no DOC401 either: fully silent.
    #[test]
    fn small_unclassified_binary_blob_is_silent() {
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        write_bytes(
            dir.path(),
            "assets/blob.bin",
            b"\x00\x01\x02\xff\xfe\x00binary",
        );
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result.diagnostics.is_empty(),
            "binary blob must be silent, got: {:?}",
            result.diagnostics
        );
    }

    // Lane A: a huge unclassified blob is DOC401 via the metadata-only
    // size check, without any content read. The file is made unreadable
    // (unix) so any content probe would surface as DOC006 instead: the
    // absence of DOC006 proves no read was attempted (on unix), while
    // the DOC401 itself proves the metadata guard fired.
    #[test]
    fn huge_unclassified_blob_is_doc401_without_content_read() {
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        write_bytes(dir.path(), "docs/real.md", b"# Real\n");
        let path = dir.path().join("assets/big.bin");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            // Sparse: instant, no 3 MiB of dirty pages.
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(MAX_DOCUMENT_BYTES + 1024).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        assert_eq!(
            unclassified_size_over_guard(&path),
            Some(MAX_DOCUMENT_BYTES + 1024)
        );
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC401" && d.path == "assets/big.bin"),
            "expected DOC401, got: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "assets/big.bin"),
            "no content probe may run (would be DOC006), got: {:?}",
            result.diagnostics
        );
        assert!(
            !result.documents.iter().any(|d| d.rel == "assets/big.bin"),
            "over-guard file must not be listed as a document"
        );
    }

    // Lane A: an unclassified .md holding binary garbage still reports
    // DOC010 (rel-based, no content read) and never DOC006.
    #[test]
    fn unclassified_md_with_binary_bytes_still_doc010_no_doc006() {
        let dir = tempfile::tempdir().unwrap();
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "adr", "paths": ["docs/adr/*.md"]}]
        }))
        .unwrap();
        write_bytes(dir.path(), "docs/stray.md", b"# T\x00\xff\xfe\n");
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result.diagnostics.iter().any(|d| d.id == "DOC010"
                && d.path == "docs/stray.md"
                && d.severity == Severity::Error),
            "DOC010 must fire from the file list, got: {:?}",
            result.diagnostics
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "docs/stray.md"),
            "unclassified bytes must never be probed, got: {:?}",
            result.diagnostics
        );
    }

    // Lane A: invalid UTF-8 in a CLASSIFIED document is still an explicit
    // deterministic DOC006 error (fail-closed, never a silent pass).
    #[test]
    fn invalid_utf8_classified_doc_still_doc006() {
        let dir = tempfile::tempdir().unwrap();
        let contract = spec_contract();
        write_bytes(dir.path(), "docs/bad.md", b"# T\xff\xfe\n");
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "docs/bad.md"),
            "classified invalid UTF-8 must stay DOC006, got: {:?}",
            result.diagnostics
        );
    }

    // Lane A: explicit classification is never excluded by extension
    // alone. An odd-extension file covered by a documentType is fully
    // read and checked (content rules still run on it).
    #[test]
    fn explicitly_classified_odd_extension_still_checked() {
        let dir = tempfile::tempdir().unwrap();
        let contract: Contract = serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "blob",
                "paths": ["assets/*.bin"],
                "requiredSections": ["Overview"],
            }]
        }))
        .unwrap();
        write_bytes(
            dir.path(),
            "assets/data.bin",
            b"# Title\n\nbody without the section\n",
        );
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        let listed = result
            .documents
            .iter()
            .find(|d| d.rel == "assets/data.bin")
            .expect("classified odd-extension file must be parsed");
        assert_eq!(listed.document_type.as_deref(), Some("blob"));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC002" && d.path == "assets/data.bin"),
            "content checks must run on classified odd extensions, got: {:?}",
            result.diagnostics
        );
        // And unreadable bytes in a classified odd-extension file stay DOC006.
        let dir = tempfile::tempdir().unwrap();
        write_bytes(dir.path(), "assets/data.bin", b"\x00\x01\xff\xfe\n");
        let result = crate::analyze(dir.path(), &contract, &AnalyzeOptions::default()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "DOC006" && d.path == "assets/data.bin"),
            "classified binary bytes must stay DOC006, got: {:?}",
            result.diagnostics
        );
    }

    // R11: FIFOs must be refused by the metadata gate, never opened.
    // Opening a FIFO for reading blocks forever, so the file-type
    // check must run before any open. (Pre-fix this test hangs inside
    // File::open; run it under `timeout` to observe the block.)
    #[cfg(unix)]
    #[test]
    fn fifo_is_refused_without_opening() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe.md");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo must be available for this test");
        assert!(status.success(), "mkfifo failed");
        match read_document_text(&fifo) {
            DocumentReadOutcome::Io(e) => {
                assert!(
                    e.contains("non-regular"),
                    "FIFO refusal must name the cause, got: {e}"
                );
            }
            other => panic!("FIFO must be refused without opening, got {other:?}"),
        }
    }

    // R11-a: metadata failure returns Io immediately instead of
    // falling through to open(). A missing path can never block or be
    // misread; the concrete OS error is preserved.
    #[test]
    fn missing_path_fails_closed_without_open() {
        let dir = tempfile::tempdir().unwrap();
        match read_document_text(&dir.path().join("no-such-file.md")) {
            DocumentReadOutcome::Io(_) => {}
            other => panic!("missing file must be Io, got {other:?}"),
        }
    }

    // R11: directories are non-regular files too: refused by the
    // metadata gate, never read.
    #[test]
    fn directory_is_refused_as_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        match read_document_text(dir.path()) {
            DocumentReadOutcome::Io(e) => {
                assert!(
                    e.contains("non-regular"),
                    "directory refusal must name the cause, got: {e}"
                );
            }
            other => panic!("directory must be refused, got {other:?}"),
        }
    }
}
