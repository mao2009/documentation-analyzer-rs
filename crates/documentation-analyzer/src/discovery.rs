//! File discovery: glob-based classification with safety guards.
//!
//! - Symlinks are never followed (both root and entries).
//! - Absolute patterns, `..`, and escapes outside `root` are rejected.
//! - Classification is first-match-wins over `documentTypes` order.

use std::path::{Path, PathBuf};

use documentation_contract::Contract;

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

pub fn discover_files(root: &Path, contract: &Contract) -> anyhow::Result<Vec<DiscoveredFile>> {
    let mut out = Vec::new();
    // Never descend into .git / target. filter_entry is chained directly
    // so the iterator type stays consistent.
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target"
        });
    for entry in walker {
        let entry = entry.map_err(|e| DiscoveryError::Walk(e.to_string()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        // Skip symlinks entirely (never follow or classify them).
        if entry.file_type().is_symlink() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| DiscoveryError::Walk(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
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

fn classify(rel: &str, contract: &Contract) -> anyhow::Result<Option<String>> {
    for dt in &contract.document_types {
        if matches_any(&dt.paths, rel)? && !matches_any(&dt.exclude, rel)? {
            return Ok(Some(dt.name.clone()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_patterns() {
        let err = matches_any(&["../x/*.md".to_string()], "a/b.md").unwrap_err();
        assert!(err.to_string().contains("unsafe"));
    }
}
