//! `documentation-analyzer` CLI.
//!
//! Exit codes: 0 = pass, 1 = rule violations, 2 = config/analysis/execution error.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use documentation_analyzer::verification::{
    BaseStatus, Check, CheckId, CheckReason, CheckState, ContractAtBase, TrustedContractStatus,
    Verification, VerificationReport,
};

#[derive(Debug, Parser)]
#[command(
    name = "documentation-analyzer",
    version,
    about = "Contract-driven documentation enforcement"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize a starter contract and templates.
    Init(InitArgs),
    /// Check documents against the contract (exit 0 = pass, 1 = violations, 2 = config error).
    Check(CheckArgs),
    /// Validate the contract file itself.
    ValidateContract(ValidateArgs),
    /// List effective rules.
    ListRules(ListRulesArgs),
    /// Explain a diagnostic ID.
    Explain(ExplainArgs),
    /// Scaffold a new document from the contract.
    New(NewArgs),
    /// Print the document link graph as pretty JSON.
    Graph(GraphArgs),
}

#[derive(Debug, Args)]
struct InitArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
    #[arg(long, default_value = "false")]
    force: bool,
}

/// Machine-readable output format for `check`.
///
/// A third format (e.g. SARIF) plugs in here as a new variant plus one
/// `match` arm in `cmd_check`; the JSON shape for existing variants stays
/// byte-identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    /// Structured verification-coverage envelope (opt-in; `text` and
    /// `json` keep their exact output and exit codes).
    JsonReport,
}

#[derive(Debug, Args)]
struct CheckArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
    #[arg(long)]
    base: Option<String>,
    #[arg(long)]
    head: Option<String>,
    /// Output format: text (human-readable), json (pretty-printed
    /// diagnostics array), or json-report (verification-coverage envelope).
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    #[arg(long, default_value = "false")]
    strict: bool,
    #[arg(long)]
    trusted_contract: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ValidateArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
}

#[derive(Debug, Args)]
struct ListRulesArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
}

#[derive(Debug, Args)]
struct GraphArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
}

#[derive(Debug, Args)]
struct ExplainArgs {
    id: String,
}

#[derive(Debug, Args)]
struct NewArgs {
    #[arg(long, default_value = ".")]
    root: PathBuf,
    #[arg(long, default_value = "documentation.contract.json")]
    contract: PathBuf,
    #[arg(value_name = "TYPE")]
    doc_type: String,
    #[arg(value_name = "PATH")]
    path: PathBuf,
    /// Front-matter date value (YYYY-MM-DD). When absent the date key is
    /// omitted so a missing date surfaces honestly as DOC006 instead of a
    /// fabricated value.
    #[arg(long, value_name = "YYYY-MM-DD")]
    date: Option<String>,
}

fn main() {
    let code = match run() {
        Ok(pass) => {
            if pass {
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run() -> Result<bool> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init(a) => cmd_init(a).map(|()| true),
        Command::Check(a) => cmd_check(a),
        Command::ValidateContract(a) => cmd_validate(a).map(|()| true),
        Command::ListRules(a) => cmd_list_rules(a).map(|()| true),
        Command::Explain(a) => cmd_explain(a).map(|()| true),
        Command::New(a) => cmd_new(a).map(|()| true),
        Command::Graph(a) => cmd_graph(a).map(|()| true),
    }
}

fn contract_path(root: &Path, contract: &Path) -> PathBuf {
    if contract.is_absolute() {
        contract.to_path_buf()
    } else {
        root.join(contract)
    }
}

fn cmd_init(args: InitArgs) -> Result<()> {
    let dest = contract_path(&args.root, &args.contract);
    if dest.exists() && !args.force {
        anyhow::bail!(
            "contract already exists at {} (use --force to overwrite)",
            dest.display()
        );
    }
    std::fs::create_dir_all(dest.parent().unwrap_or(std::path::Path::new(".")))?;
    std::fs::write(&dest, STARTER_CONTRACT)?;
    println!("wrote {}", dest.display());
    Ok(())
}

fn cmd_validate(args: ValidateArgs) -> Result<()> {
    let path = contract_path(&args.root, &args.contract);
    let contract = documentation_contract::load_contract(&path)
        .with_context(|| format!("invalid contract {}", path.display()))?;
    println!(
        "contract OK: schemaVersion={}, {} documentTypes, {} changeRequirements",
        contract.schema_version,
        contract.document_types.len(),
        contract.change_requirements.len()
    );
    Ok(())
}

fn cmd_check(args: CheckArgs) -> Result<bool> {
    let path = contract_path(&args.root, &args.contract);
    let contract = match documentation_contract::load_contract(&path) {
        Ok(c) => c,
        Err(e) => {
            if args.format == OutputFormat::JsonReport {
                let report = candidate_contract_error_report(
                    &args.root,
                    args.base.as_deref(),
                    &args.contract,
                    &args.trusted_contract,
                    &e,
                )?;
                println!("{}", report.to_json_pretty()?);
            }
            return Err(e).with_context(|| format!("invalid contract {}", path.display()));
        }
    };
    let trusted = match &args.trusted_contract {
        Some(p) => match documentation_contract::load_contract(p) {
            Ok(c) => Some(c),
            Err(e) => {
                if args.format == OutputFormat::JsonReport {
                    let report = trusted_contract_error_report(
                        &args.root,
                        args.base.as_deref(),
                        &args.contract,
                        &args.trusted_contract,
                        &e,
                    )?;
                    println!("{}", report.to_json_pretty()?);
                }
                return Err(e).with_context(|| format!("invalid trusted contract {}", p.display()));
            }
        },
        None => None,
    };
    let options = documentation_analyzer::AnalyzeOptions {
        strict: args.strict,
        base: args.base.clone(),
        head: args.head.clone(),
        trusted_contract: trusted,
        trusted_contract_path: args.trusted_contract.clone(),
        contract_path: Some(args.contract.clone()),
    };
    let result = match documentation_analyzer::analyze(&args.root, &contract, &options) {
        Ok(r) => r,
        Err(e) => {
            if args.format == OutputFormat::JsonReport {
                let report = analysis_error_report(
                    &args.root,
                    args.base.as_deref(),
                    &args.contract,
                    &args.trusted_contract,
                    &e,
                )?;
                println!("{}", report.to_json_pretty()?);
            }
            return Err(e);
        }
    };
    match args.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&result.diagnostics)?);
        }
        OutputFormat::JsonReport => {
            let report =
                VerificationReport::new(result.verification.clone(), result.diagnostics.clone());
            println!("{}", report.to_json_pretty()?);
        }
        OutputFormat::Text => {
            if result.diagnostics.is_empty() {
                println!("OK: no diagnostics");
            } else {
                for d in &result.diagnostics {
                    let loc = match (d.line, d.column) {
                        (Some(l), Some(c)) => format!(":{l}:{c}"),
                        (Some(l), None) => format!(":{l}"),
                        _ => String::new(),
                    };
                    println!("[{}] {} {}{}: {}", d.severity, d.id, d.path, loc, d.message);
                    if let Some(r) = &d.remediation {
                        println!("  remediation: {r}");
                    }
                }
            }
        }
    }
    Ok(documentation_analyzer::is_pass(
        &result.diagnostics,
        args.strict,
    ))
}

/// Base facts for an envelope: resolve read-only when a base was
/// requested, and query the same contract path at that base. `contractAtBase`
/// reflects only that query -- never the trusted file's load result.
fn base_status_for(root: &Path, base: Option<&str>, contract: &Path) -> BaseStatus {
    match base {
        None => BaseStatus::not_requested(),
        Some(b) => {
            let resolved_sha = documentation_analyzer::git::resolve_base(root, b).ok();
            let contract_at_base = match &resolved_sha {
                Some(sha) => {
                    match documentation_analyzer::git::contract_at_base(root, sha, contract) {
                        documentation_analyzer::git::BlobPresence::Present => {
                            ContractAtBase::Present
                        }
                        documentation_analyzer::git::BlobPresence::Absent => ContractAtBase::Absent,
                        documentation_analyzer::git::BlobPresence::Unreadable => {
                            ContractAtBase::Unreadable
                        }
                    }
                }
                None => ContractAtBase::NotChecked,
            };
            BaseStatus {
                requested: true,
                resolved_sha,
                contract_at_base,
            }
        }
    }
}

fn trusted_status(trusted: &Option<PathBuf>) -> TrustedContractStatus {
    TrustedContractStatus::caller_supplied(trusted.as_ref().map(|p| p.display().to_string()))
}

fn base_diff_check(base_status: &BaseStatus) -> Check {
    if base_status.requested {
        Check::unevaluated_without_reason(CheckId::BaseDiff, true, CheckState::Skipped)
    } else {
        Check::unevaluated(
            CheckId::BaseDiff,
            false,
            CheckState::Skipped,
            CheckReason::NoBaseRequested,
        )
    }
}

/// Exit-2 envelope for an unloadable trusted contract. The trusted-file load
/// failure lives only in the trusted-contract check (`base-contract-invalid`);
/// `base.contractAtBase` is the independent base query. The stderr message
/// and exit code are unchanged.
fn trusted_contract_error_report(
    root: &Path,
    base: Option<&str>,
    contract: &Path,
    trusted: &Option<PathBuf>,
    err: &documentation_contract::ContractError,
) -> Result<VerificationReport> {
    let base_status = base_status_for(root, base, contract);
    let checks = vec![
        Check::unevaluated_without_reason(CheckId::Worktree, true, CheckState::Skipped),
        base_diff_check(&base_status),
        Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::Error,
            CheckReason::BaseContractInvalid,
        )
        .with_detail(err.to_string()),
    ];
    let verification = Verification::new(checks, base_status, trusted_status(trusted), &[], false);
    Ok(VerificationReport::new(verification, Vec::new()))
}

/// Exit-2 envelope for an unloadable candidate contract when `json-report`
/// is selected: no target/pass envelope is ever emitted on this path.
fn candidate_contract_error_report(
    root: &Path,
    base: Option<&str>,
    contract: &Path,
    trusted: &Option<PathBuf>,
    err: &documentation_contract::ContractError,
) -> Result<VerificationReport> {
    let base_status = base_status_for(root, base, contract);
    let trusted_check = match trusted {
        Some(_) => {
            Check::unevaluated_without_reason(CheckId::TrustedContract, false, CheckState::Skipped)
        }
        None => Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::Skipped,
            CheckReason::TrustedContractNotProvided,
        ),
    };
    let checks = vec![
        Check::unevaluated(
            CheckId::Worktree,
            true,
            CheckState::Error,
            CheckReason::AnalysisError,
        )
        .with_detail(err.to_string()),
        base_diff_check(&base_status),
        trusted_check,
    ];
    let verification = Verification::new(checks, base_status, trusted_status(trusted), &[], false);
    Ok(VerificationReport::new(verification, Vec::new()))
}

/// Exit-2 envelope for a fatal analysis error when `json-report` is
/// selected. No target/pass envelope is ever emitted on this path.
fn analysis_error_report(
    root: &Path,
    base: Option<&str>,
    contract: &Path,
    trusted: &Option<PathBuf>,
    err: &anyhow::Error,
) -> Result<VerificationReport> {
    let base_status = base_status_for(root, base, contract);
    let base_diff = if base_status.requested {
        Check::unevaluated(
            CheckId::BaseDiff,
            true,
            CheckState::Skipped,
            CheckReason::AnalysisError,
        )
    } else {
        Check::unevaluated(
            CheckId::BaseDiff,
            false,
            CheckState::Skipped,
            CheckReason::NoBaseRequested,
        )
    };
    let checks = vec![
        Check::unevaluated(
            CheckId::Worktree,
            true,
            CheckState::Error,
            CheckReason::AnalysisError,
        )
        .with_detail(err.to_string()),
        base_diff,
        Check::unevaluated(
            CheckId::TrustedContract,
            false,
            CheckState::Skipped,
            CheckReason::TrustedContractNotProvided,
        ),
    ];
    let verification = Verification::new(checks, base_status, trusted_status(trusted), &[], false);
    Ok(VerificationReport::new(verification, Vec::new()))
}

fn cmd_list_rules(args: ListRulesArgs) -> Result<()> {
    let path = contract_path(&args.root, &args.contract);
    let contract = documentation_contract::load_contract(&path)?;
    for dt in &contract.document_types {
        println!("type: {}", dt.name);
        println!("  paths: {}", dt.paths.join(", "));
        if !dt.required_sections.is_empty() {
            println!("  requiredSections: {}", dt.required_sections.join(", "));
        }
        if !dt.required_metadata.is_empty() {
            println!("  requiredMetadata: {}", dt.required_metadata.join(", "));
        }
    }
    for cr in &contract.change_requirements {
        println!("changeRequirement: {} when={:?}", cr.id, cr.when.paths);
    }
    Ok(())
}

fn cmd_explain(args: ExplainArgs) -> Result<()> {
    match explain_text(&args.id) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(()) => anyhow::bail!("unknown diagnostic id '{}'", args.id),
    }
}

fn explain_text(id: &str) -> Result<String, ()> {
    let upper = id.to_uppercase();
    let body = match upper.as_str() {
        "DOC001" => "DOC001 (planned; not yet emitted) missing required document list. Reserved for an explicit requiredDocuments contract field.",
        "DOC002" => "DOC002 missing/duplicate required section: add the '## <Section>' heading (aliases allowed) or merge duplicates. Headings inside fenced code blocks do not count.",
        "DOC003" => "DOC003 empty section: fill the section body with real content; whitespace or HTML comments alone do not count.",
        "DOC004" => "DOC004 filename violation: rename the file to match filenamePattern.",
        "DOC005" => "DOC005 (planned; not yet emitted) placement violation. Reserved for required-placement rules beyond paths classification.",
        "DOC006" => "DOC006 unreadable or invalid document input (missing required metadata; \"-\" template marker; refused symlink/non-regular file; invalid UTF-8; NUL bytes; refused front matter): fix the cause and re-run. Fail-closed: never a silent pass.",
        "DOC007" => "DOC007 invalid metadata value: use one of the allowed values.",
        "DOC008" => "DOC008 duplicate document id: assign a unique id to each document; align ADR id with filename.",
        "DOC009" => "DOC009 broken reference: fix the relative link or anchor; external URLs are not fetched.",
        "DOC010" => "DOC010 unclassified document: add a documentType covering the path or move the file.",
        "DOC011" => "DOC011 banned placeholder: replace TODO/TBD/FIXME-style placeholders with final text. Inline code spans are exempt; fenced code is never scanned.",
        "DOC012" => "DOC012 section order violation: reorder sections to match sectionOrder.",
        "DOC101" => "DOC101 missing ADR/document creation: the source change requires a new ADR or document in the same change.",
        "DOC102" => "DOC102 missing document update / git failure / unreadable obligation content (cannot be verified, incl. oversize base blobs and whitespace-only edits): update the required docs, or fix the unresolvable --base commit (fail-closed).",
        "DOC103" => "DOC103 accepted-ADR modification: accepted ADR bodies are immutable (metadata-only edits allowed); create a superseding ADR instead. Enforced on --base/--head diffs.",
        "DOC104" => "DOC104 invalid status transition: follow the statusTransitions map. Enforced on --base/--head diffs; types without a map allow any transition.",
        "DOC105" => "DOC105 missing successor: a superseded ADR must name an existing successor ADR.",
        "DOC106" => "DOC106 successor inconsistency: the referenced ADR does not exist or forms a cycle.",
        "DOC107" => "DOC107 reference to deprecated/superseded ADR: link to the current ADR instead.",
        "DOC108" => "DOC108 ADR deleted: do not delete ADRs; supersede them.",
        "DOC201" => "DOC201 protected contract changed: the contract itself was modified; CI must verify against the trusted base contract.",
        "DOC202" => "DOC202 diagnostic severity relaxed: a required rule was removed or weakened without Owner approval.",
        "DOC203" => "DOC203 verification target excluded: unjustified new exclude patterns vs the trusted contract. Enforced with --trusted-contract.",
        "DOC204" => "DOC204 (planned; not yet emitted) baseline file protection. Reserved for a future baseline ratchet; unexpected baseline edits surface today as DOC206.",
        "DOC205" => "DOC205 exception added without approval: remove it or obtain Owner approval.",
        "DOC206" => "DOC206 trusted verification base changed: a protected path changed; CI must use the base-revision contract.",
        "DOC301" => "DOC301 (partial) traceability: broken local links/anchors are enforced today; required-reference relations are planned.",
        "DOC302" => "DOC302 value mismatch: a regex-captured document claim differs from its structured source value, or a transcription table row does not repeat the canonical table value for an explicitly mapped column/key (tableComparisons). Comparison is byte-exact against the canonical scalar (strings as-is, shortest-decimal integers, shortest-roundtrip floats, true/false); fenced and inline code never count. Historical document types are exempt from valueAssertions. Fix the claim, the transcription, or the source.",
        "DOC304" => "DOC304 markdown table violation: a contract-selected Markdown table (markdownTables) is missing or ambiguous, has duplicate columns, lacks a required/key/constrained column, has an empty required cell, a duplicate key, or a cell violating its pattern/enum constraint. Tables inside code fences are never selected. Selection is documentType plus enclosing heading; exactly one table must match. Fix the table or the contract.",
        "DOC305" => "DOC305 ID traceability violation: a definition ID is empty or duplicated, a reference names an ID that is not defined, or (with requireComplete) a defined ID has no reference. Values are compared literally; ID range notation is never expanded, so a range cell must be literally defined or it is an undefined reference. Fix the table values or the contract.",
        "DOC303" => "DOC303 orphan document: a classified document unreachable from freshness.orphanDocuments entry points (reachability is transitive; entry points, excludes, and historical types are exempt). Link it from an entry-point-reachable page or add an entry point.",
        "DOC401" => "DOC401 over-documentation or oversized input: the change adds too much, too large (single documents over 2 MiB, incl. capped reads), or disallowed documentation. Split, shrink, or request an explicit exception.",
        _ => return Err(()),
    };
    Ok(format!("{upper}: {body}"))
}

fn cmd_new(args: NewArgs) -> Result<()> {
    let path = contract_path(&args.root, &args.contract);
    let contract = documentation_contract::load_contract(&path)?;
    let dt = contract
        .document_type(&args.doc_type)
        .with_context(|| format!("unknown documentType '{}'", args.doc_type))?;
    if let Some(date) = &args.date {
        if !is_valid_date(date) {
            anyhow::bail!("invalid --date '{date}': expected YYYY-MM-DD");
        }
    }
    let dest = resolve_new_dest(&args.root, &args.path)?;
    if dest.exists() {
        anyhow::bail!("refusing to overwrite existing file {}", dest.display());
    }
    let mut out = String::from("---\n");
    for key in &dt.required_metadata {
        let value: Option<String> = if key == "status" {
            Some(
                dt.allowed_statuses
                    .as_ref()
                    .and_then(|s| s.first())
                    .cloned()
                    .unwrap_or_else(|| "proposed".to_string()),
            )
        } else if key == "date" {
            // No fabricated default: without --date the key is omitted so
            // the gap surfaces honestly as DOC006.
            args.date.clone()
        } else if key == "id" {
            Some(
                args.path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
            )
        } else {
            // Non-empty stub so required-metadata checks pass; the author
            // replaces it with real content (never a banned placeholder).
            // See DOC006 help: "-" is an unfilled template marker.
            Some("-".to_string())
        };
        if let Some(value) = value {
            out.push_str(&format!("{}: {}\n", key, yaml_escape(&value)));
        }
    }
    out.push_str("---\n\n");
    for section in &dt.required_sections {
        // Starter prose, not a banned placeholder: a fresh scaffold passes
        // its own gate (DOC003/DOC011) and the author fills in real content.
        out.push_str(&format!(
            "## {section}\n\nDescribe the {} here.\n\n",
            section.to_lowercase()
        ));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&dest, out)?;
    println!("created {}", dest.display());
    Ok(())
}

/// True when `s` matches `^\d{4}-\d{2}-\d{2}$`.
fn is_valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if i == 4 || i == 7 {
            continue;
        }
        if !c.is_ascii_digit() {
            return false;
        }
    }
    // Shape is not enough (`2026-13-99` would pass): range-check the
    // calendar date, including leap-year February.
    let num = |lo: usize, hi: usize| -> u32 {
        b[lo..hi]
            .iter()
            .fold(0u32, |acc, c| acc * 10 + u32::from(c - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    if month == 0 || month > 12 || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

/// Quote a front-matter scalar when it would otherwise parse ambiguously:
/// values containing `:`, `#`, `"`, `'`, newlines, or leading/trailing
/// spaces are wrapped in double quotes with `\`, `"`, newlines, and
/// carriage returns escaped.
fn yaml_escape(value: &str) -> String {
    // A bare `-` (or other bare indicators / keywords) would misparse as
    // YAML syntax, so quote it: `new` stubs stay parseable and the engine
    // flags the "-" template marker deterministically.
    let bare_indicator = matches!(value, "-" | "~" | "null" | "true" | "false")
        || value.starts_with(['-', '?', ':', '*', '&', '!', '|', '>', '%', '@', '`'])
        || value.parse::<i64>().is_ok()
        || value.parse::<f64>().is_ok();
    let needs_quotes = value.is_empty()
        || bare_indicator
        || value.contains(':')
        || value.contains('#')
        || value.contains('"')
        || value.contains('\'')
        || value.contains('\n')
        || value.contains('\r')
        || value.starts_with(' ')
        || value.starts_with('\t')
        || value.ends_with(' ')
        || value.ends_with('\t');
    if !needs_quotes {
        return value.to_string();
    }
    let mut q = String::with_capacity(value.len() + 2);
    q.push('"');
    for c in value.chars() {
        match c {
            '\\' => q.push_str("\\\\"),
            '"' => q.push_str("\\\""),
            '\n' => q.push_str("\\n"),
            '\r' => q.push_str("\\r"),
            _ => q.push(c),
        }
    }
    q.push('"');
    q
}

/// Resolve a `new` target under `--root` and refuse escapes.
///
/// Absolute targets must already sit under the (absolutized) root;
/// relative targets are joined onto the root and lexically normalized so
/// `..` cannot escape. Every existing ancestor strictly below the root
/// is checked with `symlink_metadata` so a scaffold can never be written
/// through a symlinked parent directory.
fn resolve_new_dest(root: &Path, raw: &Path) -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("cannot determine current directory")?;
    let abs_root = if root.is_absolute() {
        normalize_path(root)
    } else {
        normalize_path(&cwd.join(root))
    };
    let dest = if raw.is_absolute() {
        normalize_path(raw)
    } else {
        normalize_path(&abs_root.join(raw))
    };
    if dest != abs_root && !dest.starts_with(&abs_root) {
        anyhow::bail!(
            "refusing to write outside --root: {} is not under {}",
            raw.display(),
            root.display()
        );
    }
    if dest == abs_root {
        anyhow::bail!(
            "refusing to write: {} resolves to --root itself",
            raw.display()
        );
    }
    // Refuse symlink parents below the root (the root itself is the
    // caller's explicit anchor, e.g. a /tmp symlink on macOS, and is
    // exempt). Only existing ancestors can be symlinks.
    if let Some(parent) = dest.parent() {
        let mut anc = parent;
        loop {
            if anc == abs_root {
                break;
            }
            match std::fs::symlink_metadata(anc) {
                Ok(md) if md.file_type().is_symlink() => {
                    anyhow::bail!(
                        "refusing to write through symlinked directory {}",
                        anc.display()
                    );
                }
                _ => {}
            }
            match anc.parent() {
                Some(p) if p != anc => anc = p,
                _ => break,
            }
            if !anc.starts_with(&abs_root) {
                break;
            }
        }
    }
    Ok(dest)
}

/// Lexically normalize a path, resolving `.` and `..` without touching
/// the filesystem.
fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop a normal component; otherwise preserve `..` so the
                // escape check below can reject it.
                if !out.pop() {
                    out.push("..");
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn cmd_graph(args: GraphArgs) -> Result<()> {
    let path = contract_path(&args.root, &args.contract);
    let contract = documentation_contract::load_contract(&path)
        .with_context(|| format!("invalid contract {}", path.display()))?;
    // Default options, no base: the graph reflects the working tree only.
    let options = documentation_analyzer::AnalyzeOptions::default();
    let result = documentation_analyzer::analyze(&args.root, &contract, &options)?;

    let mut nodes: Vec<serde_json::Value> = Vec::new();
    for doc in &result.documents {
        if let Some(doc_type) = &doc.document_type {
            nodes.push(serde_json::json!({"path": doc.rel, "type": doc_type}));
        }
    }
    nodes.sort_by(|a, b| {
        a.get("path")
            .and_then(|v| v.as_str())
            .cmp(&b.get("path").and_then(|v| v.as_str()))
    });

    // Edges come from classified documents only. External URLs, pure
    // anchors, escapes, and dangling targets never become edges.
    let mut edge_set: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    for doc in &result.documents {
        if doc.document_type.is_none() {
            continue;
        }
        let base = Path::new(&doc.rel)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        for link in &doc.parsed.links {
            let target = link.target.trim();
            if target.is_empty() {
                continue;
            }
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
            {
                continue;
            }
            if target.starts_with('#') {
                continue;
            }
            let file_part = match target.split_once('#') {
                Some((f, _)) => f.trim(),
                None => target,
            };
            // Strip query strings like the DOC009 engine does.
            let file_part = file_part.split('?').next().unwrap_or("").trim();
            if file_part.is_empty() {
                continue;
            }
            let normalized = lexical_normalize(&base.join(file_part));
            if normalized.is_empty()
                || normalized.starts_with("..")
                || Path::new(&normalized).is_absolute()
            {
                continue;
            }
            // Mirror trace.rs: never follow symlinks when deciding
            // whether an edge target exists (is_file would follow them).
            let follows_symlink = std::fs::symlink_metadata(args.root.join(&normalized))
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            if follows_symlink || !args.root.join(&normalized).is_file() {
                continue;
            }
            edge_set.insert((doc.rel.clone(), normalized));
        }
    }
    let edges: Vec<serde_json::Value> = edge_set
        .into_iter()
        .map(|(from, to)| serde_json::json!({"from": from, "to": to}))
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({"nodes": nodes, "edges": edges}))?
    );
    Ok(())
}

/// Lexically normalize a relative path, resolving `.` and `..` without
/// touching the filesystem. Local to this file; mirrors the engine's
/// link resolution so graph edges match DOC009 reachability.
fn lexical_normalize(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|p| p != "..") {
                    parts.pop();
                } else {
                    parts.push("..".to_string());
                }
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            Component::RootDir | Component::Prefix(_) => {
                parts.push(comp.as_os_str().to_string_lossy().to_string());
            }
        }
    }
    parts.join("/")
}

const STARTER_CONTRACT: &str = r#"{
  "schemaVersion": 1,
  "documentTypes": [
    {
      "name": "adr",
      "paths": ["docs/adr/*.md"],
      "filenamePattern": "^[0-9]{4}-[a-z0-9-]+\\.md$",
      "requiredMetadata": ["id", "status", "date"],
      "requiredSections": ["Context", "Decision", "Alternatives", "Consequences"],
      "allowedStatuses": ["proposed", "accepted", "rejected", "deprecated", "superseded"],
      "uniqueIds": true,
      "allowEmptySections": false
    },
    {
      "name": "readme",
      "paths": ["README.md", "README.ja.md"],
      "requiredMetadata": [],
      "requiredSections": [],
      "uniqueIds": false,
      "allowEmptySections": true
    }
  ],
  "changeRequirements": [],
  "protected": {
    "paths": ["documentation.contract.json", "schemas/*.json", ".github/workflows/*.yml"]
  },
  "exceptions": [],
  "overDocumentation": {
    "maxBytesPerDocument": 2097152,
    "maxAddedDocuments": 10
  }
}
"#;
