//! Deterministic documentation contract enforcement engine.
//!
//! No LLM, no network by default. Analysis is deterministic: diagnostics are
//! sorted by (rule, path, line) before being returned.

pub mod adr;
pub mod change;
pub mod discovery;
pub mod evasion;
pub mod freshness;
pub mod git;
pub mod ids;
pub mod markdown;
pub mod overdoc;
pub mod rules;
pub mod tables;
pub mod trace;
pub mod verification;

use std::path::{Path, PathBuf};

use documentation_contract::Contract;
use serde::{Deserialize, Serialize};

/// Diagnostic severity. `Disabled` is only valid via explicit exception config
/// and is never emitted as a diagnostic; it records intent in explain output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
    Disabled,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Error => write!(f, "error"),
            Severity::Warning => write!(f, "warning"),
            Severity::Info => write!(f, "info"),
            Severity::Disabled => write!(f, "disabled"),
        }
    }
}

/// A single contract violation or observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: String,
    pub severity: Severity,
    pub message: String,
    #[serde(rename = "documentType", skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    pub path: String,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(rename = "contractRef", skip_serializing_if = "Option::is_none")]
    pub contract_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl Diagnostic {
    pub fn error(
        id: &str,
        path: &str,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id: id.to_string(),
            severity: Severity::Error,
            message: message.into(),
            document_type: None,
            path: path.to_string(),
            line: None,
            column: None,
            contract_ref: None,
            expected: None,
            actual: None,
            remediation: Some(remediation.into()),
        }
    }
}

/// A parsed document with its classification.
#[derive(Debug, Clone)]
pub struct AnalyzedDocument {
    pub path: PathBuf,
    pub rel: String,
    pub document_type: Option<String>,
    pub parsed: markdown::ParsedMarkdown,
}

/// Options for [`analyze`].
#[derive(Debug, Clone, Default)]
pub struct AnalyzeOptions {
    pub strict: bool,
    pub base: Option<String>,
    pub head: Option<String>,
    pub trusted_contract: Option<Contract>,
    /// Path the trusted contract was loaded from, recorded verbatim in the
    /// verification report (never inferred from git).
    pub trusted_contract_path: Option<PathBuf>,
    /// Contract path as given on the command line (relative to `root` by
    /// default). Used to query the same file at the base revision.
    pub contract_path: Option<PathBuf>,
}

/// Full analysis result.
#[derive(Debug)]
pub struct AnalysisResult {
    pub diagnostics: Vec<Diagnostic>,
    pub documents: Vec<AnalyzedDocument>,
    pub changes: Vec<git::FileChange>,
    /// Coverage of what verification actually ran; additive, consumed by
    /// the opt-in `json-report` format only.
    pub verification: verification::Verification,
}

/// Run a full analysis of `root` against `contract`.
pub fn analyze(
    root: &Path,
    contract: &Contract,
    options: &AnalyzeOptions,
) -> anyhow::Result<AnalysisResult> {
    let files = discovery::discover_files(root, contract)?;
    let mut documents = Vec::with_capacity(files.len());
    let mut diagnostics: Vec<Diagnostic> = Vec::new();

    for f in &files {
        // #15: excluded paths are out of scope entirely. They are never
        // opened and never diagnosed (no DOC401, no DOC010, no DOC006), so
        // a contract exclusion cannot turn into a bogus size error.
        if f.excluded {
            continue;
        }
        // Lane A: content is only read for classified documents.
        // Unclassified files are listed (rel + path) but never opened,
        // so binaries, images, and other non-documents cannot emit
        // DOC006 noise. The metadata-only size guard applies only when
        // the path looks like a document (Markdown under docs/ or a
        // README): a huge unclaimed binary is not an oversized document
        // (#15). The content-free listing keeps DOC010 working in the
        // rules pass (which keys off rel only).
        if f.document_type.is_none() {
            if discovery::looks_like_doc(&f.rel) {
                if let Some(size) = discovery::unclassified_size_over_guard(&f.path) {
                    diagnostics.push(Diagnostic {
                        id: "DOC401".to_string(),
                        severity: Severity::Error,
                        message: "document exceeds 2 MiB size guard".to_string(),
                        document_type: f.document_type.clone(),
                        path: f.rel.clone(),
                        line: None,
                        column: None,
                        contract_ref: None,
                        expected: Some("<= 2097152 bytes".to_string()),
                        actual: Some(format!("{size} bytes")),
                        remediation: Some(
                            "Split the document or request an explicit exception.".to_string(),
                        ),
                    });
                    continue;
                }
            }
            documents.push(AnalyzedDocument {
                path: f.path.clone(),
                rel: f.rel.clone(),
                document_type: None,
                parsed: markdown::parse_markdown(""),
            });
            continue;
        }
        // Bounded read: symlink refusal, metadata size pre-check, capped
        // read, binary (NUL) probe, then UTF-8 validation. Every
        // unanalyzable case is an explicit deterministic error below.
        let text = match discovery::read_document_text(&f.path) {
            discovery::DocumentReadOutcome::Text(t) => t,
            discovery::DocumentReadOutcome::Io(e) => {
                diagnostics.push(Diagnostic {
                    id: "DOC006".to_string(),
                    severity: Severity::Error,
                    message: format!("cannot read document: {e}"),
                    document_type: f.document_type.clone(),
                    path: f.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: None,
                    expected: None,
                    actual: None,
                    remediation: Some("Ensure the file is UTF-8 text and readable.".to_string()),
                });
                continue;
            }
            discovery::DocumentReadOutcome::NotText { reason } => {
                diagnostics.push(Diagnostic {
                    id: "DOC006".to_string(),
                    severity: Severity::Error,
                    message: format!("not a text document: {reason}"),
                    document_type: f.document_type.clone(),
                    path: f.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: None,
                    expected: Some("UTF-8 text without NUL bytes".to_string()),
                    actual: Some(reason),
                    remediation: Some("Ensure the file is UTF-8 text and readable.".to_string()),
                });
                continue;
            }
            discovery::DocumentReadOutcome::TooLarge { actual } => {
                diagnostics.push(Diagnostic {
                    id: "DOC401".to_string(),
                    severity: Severity::Error,
                    message: "document exceeds 2 MiB size guard".to_string(),
                    document_type: f.document_type.clone(),
                    path: f.rel.clone(),
                    line: None,
                    column: None,
                    contract_ref: None,
                    expected: Some("<= 2097152 bytes".to_string()),
                    actual: Some(format!(
                        "{} bytes",
                        actual.unwrap_or(discovery::MAX_DOCUMENT_BYTES + 1)
                    )),
                    remediation: Some(
                        "Split the document or request an explicit exception.".to_string(),
                    ),
                });
                continue;
            }
        };
        let parsed = markdown::parse_markdown(&text);
        documents.push(AnalyzedDocument {
            path: f.path.clone(),
            rel: f.rel.clone(),
            document_type: f.document_type.clone(),
            parsed,
        });
    }

    rules::check_documents(root, contract, &documents, &mut diagnostics);
    adr::check_adr(contract, &documents, &mut diagnostics);
    trace::check_traceability(root, contract, &documents, &mut diagnostics);
    tables::check_markdown_tables(contract, &documents, &mut diagnostics);
    tables::check_id_traceability(contract, &documents, &mut diagnostics);
    tables::check_table_comparisons(contract, &documents, &mut diagnostics);
    freshness::check_value_assertions(root, contract, &documents, &mut diagnostics);
    freshness::check(contract, &documents, &mut diagnostics);
    overdoc::check_over_documentation(contract, &documents, &mut diagnostics);

    // Worktree verification is everything above: document rules and
    // worktree-local checks. Snapshot it before git/trusted checks append so
    // the coverage report attributes diagnostics to the right check.
    let worktree_ok = is_pass(&diagnostics, options.strict);

    // Git-aware checks (diff obligations + protections). Fail-closed: a
    // requested --base that cannot be resolved is an error, never a pass.
    let diff_requested = options.base.is_some() || options.head.is_some();
    let mut diff_failure: Option<(verification::CheckReason, String)> = None;
    let changes = if diff_requested {
        match git::compute_changes(root, options.base.as_deref(), options.head.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                diff_failure = Some((
                    match &e {
                        git::GitError::UnknownBase(_) => verification::CheckReason::BaseUnavailable,
                        git::GitError::HeadMismatch(_, _) => {
                            verification::CheckReason::HeadMismatch
                        }
                        git::GitError::NotARepo(_) => verification::CheckReason::NotAGitRepository,
                        git::GitError::Command(_) => verification::CheckReason::AnalysisError,
                    },
                    e.to_string(),
                ));
                diagnostics.push(Diagnostic {
                    id: "DOC102".to_string(),
                    severity: Severity::Error,
                    message: format!("cannot compute git diff: {e}"),
                    document_type: None,
                    path: ".".to_string(),
                    line: None,
                    column: None,
                    contract_ref: None,
                    expected: Some("resolvable base/head".to_string()),
                    actual: Some(e.to_string()),
                    remediation: Some(
                        "Provide an existing base commit (e.g. origin/main) with full history fetched."
                            .to_string(),
                    ),
                });
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    // Base facts for the coverage report. Resolution is read-only and runs
    // only when a diff was requested; a failed resolution stays honest as
    // `not-checked` instead of guessing a contract state.
    let resolved_base_sha: Option<String> = if diff_requested {
        git::resolve_base(root, options.base.as_deref().unwrap_or("HEAD")).ok()
    } else {
        None
    };
    let contract_at_base = match &resolved_base_sha {
        Some(sha) => {
            let contract_path = options
                .contract_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("documentation.contract.json"));
            match git::contract_at_base(root, sha, &contract_path) {
                git::BlobPresence::Present => verification::ContractAtBase::Present,
                git::BlobPresence::Absent => verification::ContractAtBase::Absent,
                git::BlobPresence::Unreadable => verification::ContractAtBase::Unreadable,
            }
        }
        None => verification::ContractAtBase::NotChecked,
    };
    let base_status = if diff_requested {
        verification::BaseStatus {
            requested: true,
            resolved_sha: resolved_base_sha,
            contract_at_base,
        }
    } else {
        verification::BaseStatus::not_requested()
    };

    // Trusted-contract comparison is NOT gated on a non-empty diff: an
    // empty worktree diff means worktree == base, not candidate ==
    // trusted. The trusted file is caller-supplied; skipping on empty
    // would silently pass a relaxed candidate on a clean tree.
    let trusted_check = {
        let contract_present = contract_at_base == verification::ContractAtBase::Present;
        match &options.trusted_contract {
            Some(trusted) => {
                let before = diagnostics.len();
                evasion::check_against_trusted(root, trusted, contract, &changes, &mut diagnostics);
                let ok = is_pass(&diagnostics[before..], options.strict);
                verification::Check::executed(
                    verification::CheckId::TrustedContract,
                    contract_present,
                    if ok {
                        verification::CheckResult::Pass
                    } else {
                        verification::CheckResult::Fail
                    },
                )
            }
            None if contract_at_base == verification::ContractAtBase::Absent => {
                verification::Check::unevaluated(
                    verification::CheckId::TrustedContract,
                    false,
                    verification::CheckState::NotApplicable,
                    verification::CheckReason::ContractFirstIntroduced,
                )
            }
            None => verification::Check::unevaluated(
                verification::CheckId::TrustedContract,
                contract_present,
                verification::CheckState::Skipped,
                verification::CheckReason::TrustedContractNotProvided,
            ),
        }
    };

    let worktree_check = verification::Check::executed(
        verification::CheckId::Worktree,
        true,
        if worktree_ok {
            verification::CheckResult::Pass
        } else {
            verification::CheckResult::Fail
        },
    );
    let base_diff_check = match (&diff_failure, diff_requested) {
        (Some((reason, detail)), _) => verification::Check::unevaluated(
            verification::CheckId::BaseDiff,
            true,
            verification::CheckState::Error,
            *reason,
        )
        .with_detail(detail.clone()),
        (None, true) => verification::Check::executed(
            verification::CheckId::BaseDiff,
            true,
            verification::CheckResult::Pass,
        ),
        (None, false) => verification::Check::unevaluated(
            verification::CheckId::BaseDiff,
            false,
            verification::CheckState::Skipped,
            verification::CheckReason::NoBaseRequested,
        ),
    };
    let trusted_status = verification::TrustedContractStatus::caller_supplied(
        options
            .trusted_contract_path
            .as_ref()
            .map(|p| p.display().to_string()),
    );
    // Outcome is derived after every check has appended its diagnostics
    // (the protection check below runs later), so it can never disagree
    // with the exit code.

    // Pin the base revision once: every history/blob comparison below
    // (obligations, ADR history) must target the SAME snapshot the diff
    // was computed from. Resolution failure here mirrors compute_changes'
    // fail-closed DOC102, so fall back to the raw name only when the diff
    // itself already errored (changes empty + DOC102 already emitted).
    let base_name = options.base.as_deref().unwrap_or("HEAD");
    let pinned_base: Option<String> = git::resolve_base(root, base_name).ok();
    let blob_base: &str = pinned_base.as_deref().unwrap_or(base_name);

    if !changes.is_empty() {
        // Content-aware entry point: enables whitespace-only evasion
        // detection (fail-closed DOC102 inside). Pinned SHA keeps `git show`
        // aligned with the diff snapshot.
        change::check_change_requirements_with_content(
            root,
            blob_base,
            contract,
            &changes,
            &mut diagnostics,
        );
        // Accepted-ADR immutability (DOC103) and status transitions
        // (DOC104) need the same base revision the diff was computed from.
        adr::check_adr_history(
            root,
            blob_base,
            contract,
            &changes,
            &documents,
            &mut diagnostics,
        );
        overdoc::check_added_budget(contract, &changes, &mut diagnostics);
        // Without a trusted contract, any protected-path touch is
        // fail-closed (DOC206 error). With one, the comparison above
        // (which runs even on an empty diff) decides.
        if options.trusted_contract.is_none() {
            evasion::check_baseline_and_exceptions(root, contract, &changes, &mut diagnostics);
        }
    } else if options.base.is_some() {
        // Requested a diff but got zero changes: still verify protections when
        // the contract file itself changed versus base (handled above via
        // changes). Empty here means git returned no entries; record nothing.
    }

    // Coverage is finalized against the complete diagnostic set.
    let verification = verification::Verification::new(
        vec![worktree_check, base_diff_check, trusted_check],
        base_status,
        trusted_status,
        &diagnostics,
        options.strict,
    );

    // Deterministic ordering for reproducible output and AI consumption.
    diagnostics.sort_by(|a, b| {
        (a.id.clone(), a.path.clone(), a.line.unwrap_or(0)).cmp(&(
            b.id.clone(),
            b.path.clone(),
            b.line.unwrap_or(0),
        ))
    });

    Ok(AnalysisResult {
        diagnostics,
        documents,
        changes,
        verification,
    })
}

/// Returns true when the result passes: errors always fail, warnings fail
/// only in strict mode, info/disabled never fail. `Disabled` is never
/// emitted; it is accepted here for exhaustiveness.
pub fn is_pass(diagnostics: &[Diagnostic], strict: bool) -> bool {
    diagnostics.iter().all(|d| match d.severity {
        Severity::Error => false,
        Severity::Warning => !strict,
        Severity::Info | Severity::Disabled => true,
    })
}

#[cfg(test)]
mod is_pass_tests {
    use super::*;

    fn diag(severity: Severity) -> Diagnostic {
        Diagnostic {
            id: "DOC000".to_string(),
            severity,
            message: "test".to_string(),
            document_type: None,
            path: "docs/a.md".to_string(),
            line: None,
            column: None,
            contract_ref: None,
            expected: None,
            actual: None,
            remediation: None,
        }
    }

    #[test]
    fn severity_strict_matrix() {
        // (severity, strict, expected_pass)
        let cases = [
            (Severity::Error, false, false),
            (Severity::Error, true, false),
            (Severity::Warning, false, true),
            (Severity::Warning, true, false),
            (Severity::Info, false, true),
            (Severity::Info, true, true),
            (Severity::Disabled, false, true),
            (Severity::Disabled, true, true),
        ];
        for (severity, strict, expected) in cases {
            assert_eq!(
                is_pass(&[diag(severity)], strict),
                expected,
                "severity={severity:?} strict={strict}"
            );
        }
    }

    #[test]
    fn empty_passes_in_both_modes() {
        assert!(is_pass(&[], false));
        assert!(is_pass(&[], true));
    }
}
