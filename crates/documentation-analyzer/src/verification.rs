//! Verification-coverage model for `check --format json-report`.
//!
//! The model makes explicit which verification actually ran. A check that
//! did not execute (skipped / not-applicable / error) never carries
//! `result: pass`: `pass` is reserved for executed checks. The outcome is
//! derived from the checks plus the diagnostics, so the report cannot claim
//! more coverage than was achieved.
//!
//! This is additive: the legacy `text` and `json` formats keep their exact
//! output and exit codes.

use serde::{Deserialize, Serialize};

use crate::Diagnostic;

/// Version of the report envelope shape.
pub const SCHEMA_VERSION: u32 = 1;

/// Stable check identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckId {
    Worktree,
    BaseDiff,
    TrustedContract,
}

/// Whether a check ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckState {
    Executed,
    Skipped,
    NotApplicable,
    Error,
}

/// What an executed check concluded. `not-evaluated` is the only result a
/// non-executed check may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckResult {
    Pass,
    Fail,
    NotEvaluated,
}

/// Why a check did not produce a pass/fail verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckReason {
    NoBaseRequested,
    TrustedContractNotProvided,
    ContractFirstIntroduced,
    BaseUnavailable,
    BaseContractInvalid,
    HeadMismatch,
    NotAGitRepository,
    AnalysisError,
}

/// Overall verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Pass,
    WorktreeOnly,
    Fail,
    Error,
}

/// What could be established about the contract at the resolved base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractAtBase {
    Present,
    Absent,
    Unreadable,
    Invalid,
    NotChecked,
}

/// One verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub id: CheckId,
    pub required: bool,
    pub state: CheckState,
    pub result: CheckResult,
    /// Always serialized (null when the check executed).
    pub reason: Option<CheckReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Check {
    /// An executed check. `not-evaluated` is rejected: execution implies a
    /// verdict.
    pub fn executed(id: CheckId, required: bool, result: CheckResult) -> Self {
        debug_assert_ne!(result, CheckResult::NotEvaluated);
        Self {
            id,
            required,
            state: CheckState::Executed,
            result,
            reason: None,
            detail: None,
        }
    }

    /// A check that did not execute. The result is fixed to
    /// `not-evaluated`, so an unexecuted check can never claim `pass`.
    pub fn unevaluated(
        id: CheckId,
        required: bool,
        state: CheckState,
        reason: CheckReason,
    ) -> Self {
        debug_assert_ne!(state, CheckState::Executed);
        Self {
            id,
            required,
            state,
            result: CheckResult::NotEvaluated,
            reason: Some(reason),
            detail: None,
        }
    }

    /// Like [`Check::unevaluated`] but without a reason from the vocabulary
    /// (used when verification aborts before a check can be classified).
    pub fn unevaluated_without_reason(id: CheckId, required: bool, state: CheckState) -> Self {
        debug_assert_ne!(state, CheckState::Executed);
        Self {
            id,
            required,
            state,
            result: CheckResult::NotEvaluated,
            reason: None,
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Invariant: only an executed check may carry a verdict, and every
    /// executed check must carry one.
    pub fn is_consistent(&self) -> bool {
        match self.state {
            CheckState::Executed => self.result != CheckResult::NotEvaluated,
            _ => self.result == CheckResult::NotEvaluated,
        }
    }
}

/// Base-revision facts recorded for the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BaseStatus {
    pub requested: bool,
    pub resolved_sha: Option<String>,
    pub contract_at_base: ContractAtBase,
}

impl BaseStatus {
    pub fn not_requested() -> Self {
        Self {
            requested: false,
            resolved_sha: None,
            contract_at_base: ContractAtBase::NotChecked,
        }
    }

    pub fn requested(resolved_sha: Option<String>, contract_at_base: ContractAtBase) -> Self {
        Self {
            requested: true,
            resolved_sha,
            contract_at_base,
        }
    }
}

/// Where the trusted contract came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedContractSource {
    CallerSupplied,
}

/// Whether the trusted contract is known to be the contract at the base.
/// The tool compares the candidate against the file it was handed; it does
/// not read the base contract to confirm they are the same (issue #3 owns
/// base hardening). `not-verified` is therefore the only value this tool can
/// honestly report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedContractCorrespondence {
    NotVerified,
}

/// Trusted-contract provenance. Today it is always caller-supplied and its
/// correspondence to the base contract is never verified; the report never
/// claims it was read from the base revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedContractStatus {
    pub source: TrustedContractSource,
    pub correspondence: TrustedContractCorrespondence,
    pub path: Option<String>,
}

impl TrustedContractStatus {
    pub fn caller_supplied(path: Option<String>) -> Self {
        Self {
            source: TrustedContractSource::CallerSupplied,
            correspondence: TrustedContractCorrespondence::NotVerified,
            path,
        }
    }
}

/// Coverage section of the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub outcome: Outcome,
    pub checks: Vec<Check>,
    pub base: BaseStatus,
    pub trusted_contract: TrustedContractStatus,
}

impl Verification {
    pub fn new(
        checks: Vec<Check>,
        base: BaseStatus,
        trusted_contract: TrustedContractStatus,
        diagnostics: &[Diagnostic],
        strict: bool,
    ) -> Self {
        let outcome = derive_outcome(&checks, &base, diagnostics, strict);
        Self {
            outcome,
            checks,
            base,
            trusted_contract,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        for check in &self.checks {
            if !check.is_consistent() {
                return Err(format!(
                    "check {:?} is inconsistent: state={:?} result={:?}",
                    check.id, check.state, check.result
                ));
            }
        }
        Ok(())
    }

    pub fn check(&self, id: CheckId) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }
}

/// Outcome derivation shared by every producer:
///
/// - `error` only for exit-2 paths: a fatal check (invalid caller-supplied
///   contract, or an analysis abort represented by the worktree check)
///   could not run to a verdict;
/// - `fail` when an executed check failed or any diagnostic fails the gate
///   (a base-diff execution failure keeps `reason` but is `fail`, matching
///   its DOC102 exit code 1);
/// - `pass` only for a complete verification: the base was requested and
///   resolved, a contract exists at that base, and every check needed for
///   that claim (worktree, base-diff, trusted-contract) executed and passed;
///   any required check that is skipped / not-applicable / error / failed
///   disqualifies it;
/// - `worktree-only` otherwise (worktree verified, wider verification not).
fn derive_outcome(
    checks: &[Check],
    base: &BaseStatus,
    diagnostics: &[Diagnostic],
    strict: bool,
) -> Outcome {
    let fatal = checks.iter().any(|c| {
        c.state == CheckState::Error
            && match c.reason {
                Some(CheckReason::BaseContractInvalid) => true,
                // Only a worktree-check abort is fatal; a base-diff git
                // failure is reported as DOC102 and exits 1.
                Some(CheckReason::AnalysisError) => c.id == CheckId::Worktree,
                _ => false,
            }
    });
    if fatal {
        return Outcome::Error;
    }
    // An error check cannot support a pass: `fatal` is intentionally narrow
    // (exit-2 reasons), but e.g. a base-diff git failure is still an error
    // check. The CLI adds DOC102 today; the public constructor must not rely
    // on that.
    if checks.iter().any(|c| c.state == CheckState::Error) {
        return Outcome::Fail;
    }
    if checks
        .iter()
        .any(|c| c.state == CheckState::Executed && c.result == CheckResult::Fail)
    {
        return Outcome::Fail;
    }
    if !crate::is_pass(diagnostics, strict) {
        return Outcome::Fail;
    }
    if full_verification_pass(checks, base) {
        Outcome::Pass
    } else {
        Outcome::WorktreeOnly
    }
}

/// A full pass is a positive claim, so it must be earned by every check it
/// depends on:
///
/// - the base facts were actually acquired (requested, resolved, contract
///   present at that base);
/// - every required check executed and passed -- a required check that is
///   skipped, not-applicable, errored, or failed can never contribute to it;
/// - the worktree, base-diff, and trusted-contract checks are all present and
///   executed with a pass result (a missing check is not a pass).
///
/// First contract introduction stays worktree-only: the trusted check is
/// not-applicable and the contract is absent at base, so `base_ready` is
/// false and the officially allowed case is preserved without becoming a
/// pass.
fn full_verification_pass(checks: &[Check], base: &BaseStatus) -> bool {
    let base_ready = base.requested
        && base.resolved_sha.is_some()
        && base.contract_at_base == ContractAtBase::Present;
    if !base_ready {
        return false;
    }
    let every_required_passed = checks
        .iter()
        .filter(|c| c.required)
        .all(|c| c.state == CheckState::Executed && c.result == CheckResult::Pass);
    if !every_required_passed {
        return false;
    }
    [
        CheckId::Worktree,
        CheckId::BaseDiff,
        CheckId::TrustedContract,
    ]
    .iter()
    .all(|id| {
        checks.iter().any(|c| {
            c.id == *id && c.state == CheckState::Executed && c.result == CheckResult::Pass
        })
    })
}

/// The complete `json-report` envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    pub schema_version: u32,
    pub verification: Verification,
    pub diagnostics: Vec<Diagnostic>,
}

impl VerificationReport {
    pub fn new(verification: Verification, diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            verification,
            diagnostics,
        }
    }

    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!("unsupported schemaVersion {}", self.schema_version));
        }
        self.verification.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Severity;

    fn diag(id: &str) -> Diagnostic {
        Diagnostic {
            id: id.to_string(),
            severity: Severity::Error,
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

    fn base_checks(tc: Check) -> Vec<Check> {
        vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::unevaluated(
                CheckId::BaseDiff,
                false,
                CheckState::Skipped,
                CheckReason::NoBaseRequested,
            ),
            tc,
        ]
    }

    #[test]
    fn unexecuted_checks_never_carry_pass() {
        // Constructors cannot produce it: the only non-executed constructor
        // always sets not-evaluated.
        for state in [
            CheckState::Skipped,
            CheckState::NotApplicable,
            CheckState::Error,
        ] {
            let c = Check::unevaluated(
                CheckId::TrustedContract,
                true,
                state,
                CheckReason::TrustedContractNotProvided,
            );
            assert_ne!(c.result, CheckResult::Pass);
            assert_eq!(c.result, CheckResult::NotEvaluated);
            assert!(c.is_consistent());
        }
        // And the invariant predicate rejects a hand-built violation.
        let invalid = Check {
            id: CheckId::TrustedContract,
            required: true,
            state: CheckState::Skipped,
            result: CheckResult::Pass,
            reason: Some(CheckReason::TrustedContractNotProvided),
            detail: None,
        };
        assert!(!invalid.is_consistent());
    }

    #[test]
    fn outcome_matrix() {
        let tc_skipped = Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::Skipped,
            CheckReason::TrustedContractNotProvided,
        );
        let v = Verification::new(
            base_checks(tc_skipped),
            BaseStatus::not_requested(),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);
        assert!(v.validate().is_ok());

        // F6: trusted passed but no base was requested -> not a full pass.
        let tc_pass = Check::executed(CheckId::TrustedContract, true, CheckResult::Pass);
        let v = Verification::new(
            base_checks(tc_pass.clone()),
            BaseStatus::not_requested(),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);

        // F6: base resolved but no contract at base -> not a full pass.
        let v = Verification::new(
            base_checks(tc_pass.clone()),
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Absent),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);

        // Full pass needs base requested+resolved, contract present, and
        // worktree, base-diff, trusted-contract all executed and passing.
        let v = Verification::new(
            vec![
                Check::executed(CheckId::Worktree, true, CheckResult::Pass),
                Check::executed(CheckId::BaseDiff, true, CheckResult::Pass),
                tc_pass,
            ],
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::Pass);

        let tc_fail = Check::executed(CheckId::TrustedContract, true, CheckResult::Fail);
        let v = Verification::new(
            base_checks(tc_fail),
            BaseStatus::not_requested(),
            TrustedContractStatus::caller_supplied(None),
            &[diag("DOC202")],
            false,
        );
        assert_eq!(v.outcome, Outcome::Fail);

        // F3: a base-diff git failure is DOC102/exit 1, so it must be Fail,
        // never Error (Error is reserved for exit-2 envelopes).
        let base_failed = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::unevaluated(
                CheckId::BaseDiff,
                true,
                CheckState::Error,
                CheckReason::AnalysisError,
            ),
            Check::unevaluated(
                CheckId::TrustedContract,
                false,
                CheckState::Skipped,
                CheckReason::TrustedContractNotProvided,
            ),
        ];
        let v = Verification::new(
            base_failed,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::NotChecked),
            TrustedContractStatus::caller_supplied(None),
            &[diag("DOC102")],
            false,
        );
        assert_eq!(v.outcome, Outcome::Fail);

        let tc_error = Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::Error,
            CheckReason::BaseContractInvalid,
        );
        let v = Verification::new(
            base_checks(tc_error),
            BaseStatus::not_requested(),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::Error);
    }

    /// N2: even with a passing trusted check, a requested+resolved+present
    /// base, and no diagnostics, an error check must disqualify Pass. This
    /// is exactly the combination the public constructor could otherwise
    /// turn into a false pass.
    #[test]
    fn error_check_disqualifies_pass() {
        let checks = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::unevaluated(
                CheckId::BaseDiff,
                true,
                CheckState::Error,
                CheckReason::AnalysisError,
            ),
            Check::executed(CheckId::TrustedContract, true, CheckResult::Pass),
        ];
        let v = Verification::new(
            checks,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::Fail);
        assert!(v.validate().is_ok());
    }

    /// R6: a required check that did not execute must disqualify a full
    /// pass, even when the base facts are complete and the trusted check
    /// would otherwise look sufficient.
    #[test]
    fn required_unevaluated_check_never_yields_pass() {
        for (state, reason) in [
            (CheckState::Skipped, CheckReason::TrustedContractNotProvided),
            (
                CheckState::NotApplicable,
                CheckReason::ContractFirstIntroduced,
            ),
            (CheckState::Error, CheckReason::AnalysisError),
        ] {
            let checks = vec![
                Check::executed(CheckId::Worktree, true, CheckResult::Pass),
                Check::executed(CheckId::BaseDiff, true, CheckResult::Pass),
                Check::unevaluated(CheckId::TrustedContract, true, state, reason),
            ];
            let v = Verification::new(
                checks,
                BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
                TrustedContractStatus::caller_supplied(None),
                &[],
                false,
            );
            assert_ne!(v.outcome, Outcome::Pass, "state={state:?} must not pass");
            match state {
                CheckState::Error => assert_eq!(v.outcome, Outcome::Fail),
                _ => assert_eq!(v.outcome, Outcome::WorktreeOnly),
            }
            assert!(v.validate().is_ok());
        }
    }

    /// R6: a required base-diff check that is skipped cannot be papered over
    /// by a passing trusted check and complete base facts.
    #[test]
    fn skipped_required_base_diff_never_yields_pass() {
        let checks = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::unevaluated(
                CheckId::BaseDiff,
                true,
                CheckState::Skipped,
                CheckReason::NoBaseRequested,
            ),
            Check::executed(CheckId::TrustedContract, true, CheckResult::Pass),
        ];
        let v = Verification::new(
            checks,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);
    }

    /// R6: a check missing from the list is not an executed pass.
    #[test]
    fn missing_check_never_yields_pass() {
        let checks = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::executed(CheckId::TrustedContract, true, CheckResult::Pass),
        ];
        let v = Verification::new(
            checks,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);
    }

    /// R6: the genuine full-verification combination still passes.
    #[test]
    fn genuine_full_verification_passes() {
        let checks = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::executed(CheckId::BaseDiff, true, CheckResult::Pass),
            Check::executed(CheckId::TrustedContract, true, CheckResult::Pass),
        ];
        let v = Verification::new(
            checks,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Present),
            TrustedContractStatus::caller_supplied(Some("trusted.json".to_string())),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::Pass);
    }

    /// R6: first contract introduction keeps its official worktree-only
    /// outcome (not-applicable trusted check, contract absent at base).
    #[test]
    fn first_introduction_stays_worktree_only() {
        let checks = vec![
            Check::executed(CheckId::Worktree, true, CheckResult::Pass),
            Check::executed(CheckId::BaseDiff, true, CheckResult::Pass),
            Check::unevaluated(
                CheckId::TrustedContract,
                false,
                CheckState::NotApplicable,
                CheckReason::ContractFirstIntroduced,
            ),
        ];
        let v = Verification::new(
            checks,
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Absent),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        assert_eq!(v.outcome, Outcome::WorktreeOnly);
    }

    #[test]
    fn report_serialization_is_stable_and_versioned() {
        let tc = Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::NotApplicable,
            CheckReason::ContractFirstIntroduced,
        );
        let v = Verification::new(
            base_checks(tc),
            BaseStatus::requested(Some("deadbeef".to_string()), ContractAtBase::Absent),
            TrustedContractStatus::caller_supplied(None),
            &[],
            false,
        );
        let report = VerificationReport::new(v, Vec::new());
        assert!(report.validate().is_ok());
        let first = report.to_json_pretty().unwrap();
        let second = report.to_json_pretty().unwrap();
        assert_eq!(first, second);
        assert!(first.contains("\"schemaVersion\": 1"));
        assert!(first.contains("\"contractAtBase\": \"absent\""));
        assert!(first.contains("\"outcome\": \"worktree-only\""));
        // R5: the trusted contract's provenance is caller-supplied and its
        // correspondence to the base contract is explicitly not verified.
        assert!(first.contains("\"source\": \"caller-supplied\""));
        assert!(first.contains("\"correspondence\": \"not-verified\""));
    }
}
