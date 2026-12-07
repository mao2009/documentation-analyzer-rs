//! `documentation-analyzer` CLI.
//!
//! Exit codes: 0 = pass, 1 = rule violations, 2 = config/analysis/execution error.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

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
    /// Output format: text (human-readable) or json (pretty-printed diagnostics array).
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
    let contract = documentation_contract::load_contract(&path)
        .with_context(|| format!("invalid contract {}", path.display()))?;
    let trusted = match &args.trusted_contract {
        Some(p) => Some(
            documentation_contract::load_contract(p)
                .with_context(|| format!("invalid trusted contract {}", p.display()))?,
        ),
        None => None,
    };
    let options = documentation_analyzer::AnalyzeOptions {
        strict: args.strict,
        base: args.base.clone(),
        head: args.head.clone(),
        trusted_contract: trusted,
    };
    let result = documentation_analyzer::analyze(&args.root, &contract, &options)?;
    match args.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&result.diagnostics)?);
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
        "DOC006" => "DOC006 missing required metadata: add the key to the YAML front matter.",
        "DOC007" => "DOC007 invalid metadata value: use one of the allowed values.",
        "DOC008" => "DOC008 duplicate document id: assign a unique id to each document; align ADR id with filename.",
        "DOC009" => "DOC009 broken reference: fix the relative link or anchor; external URLs are not fetched.",
        "DOC010" => "DOC010 unclassified document: add a documentType covering the path or move the file.",
        "DOC011" => "DOC011 banned placeholder: replace TODO/TBD/FIXME-style placeholders with final text. Inline code spans are exempt; fenced code is never scanned.",
        "DOC012" => "DOC012 section order violation: reorder sections to match sectionOrder.",
        "DOC101" => "DOC101 missing ADR/document creation: the source change requires a new ADR or document in the same change.",
        "DOC102" => "DOC102 missing document update / git failure: update the required docs, or fix the unresolvable --base commit (fail-closed).",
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
        "DOC401" => "DOC401 over-documentation: the change adds too much, too large, or disallowed documentation. Add only what the change needs.",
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
    if args.path.exists() {
        anyhow::bail!(
            "refusing to overwrite existing file {}",
            args.path.display()
        );
    }
    let mut out = String::from("---\n");
    for key in &dt.required_metadata {
        let value = if key == "status" {
            dt.allowed_statuses
                .as_ref()
                .and_then(|s| s.first())
                .cloned()
                .unwrap_or_else(|| "proposed".to_string())
        } else if key == "date" {
            "2026-12-07".to_string()
        } else if key == "id" {
            args.path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        } else {
            // Non-empty stub so required-metadata checks pass; the author
            // replaces it with real content (never a banned placeholder).
            "-".to_string()
        };
        out.push_str(&format!("{key}: {value}\n"));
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
    if let Some(parent) = args.path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&args.path, out)?;
    println!("created {}", args.path.display());
    Ok(())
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
            if !args.root.join(&normalized).is_file() {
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
