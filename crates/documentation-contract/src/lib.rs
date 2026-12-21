//! Contract model for `documentation.contract.json`.
//!
//! The contract file is the Single Source of Truth. Unknown or invalid
//! settings are never silently ignored: loading fails loudly.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ContractError {
    #[error("failed to read contract file {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse contract JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid contract: {0}")]
    Invalid(String),
}

/// Top-level documentation contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "documentTypes", default)]
    pub document_types: Vec<DocumentType>,
    #[serde(rename = "changeRequirements", default)]
    pub change_requirements: Vec<ChangeRequirement>,
    #[serde(default)]
    pub protected: ProtectedConfig,
    #[serde(default)]
    pub exceptions: Vec<ExceptionEntry>,
    #[serde(rename = "overDocumentation", default)]
    pub over_documentation: Option<OverDocumentationConfig>,
    /// Value-level consistency assertions (ADR 0006). Absent or empty
    /// means the feature is off; check-time evaluation is Lane D.
    #[serde(rename = "valueAssertions", default)]
    pub value_assertions: Vec<ValueAssertion>,
    /// Freshness policy (ADR 0007). Absent means everything is off; each
    /// sub-check is independently opt-in with default off.
    #[serde(rename = "freshness", default)]
    pub freshness: Option<FreshnessConfig>,
    /// Markdown tables selected as structured-data sources (ADR 0010).
    /// Absent or empty means the feature is off.
    #[serde(rename = "markdownTables", default)]
    pub markdown_tables: Vec<MarkdownTable>,
    /// ID definition/reference traceability across selected tables
    /// (ADR 0010). Absent or empty means the feature is off.
    #[serde(rename = "idTraceability", default)]
    pub id_traceability: Vec<IdTraceability>,
    /// Canonical-vs-transcription value comparison across selected tables
    /// (ADR 0010). Absent or empty means the feature is off.
    #[serde(rename = "tableComparisons", default)]
    pub table_comparisons: Vec<TableComparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentType {
    pub name: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(rename = "filenamePattern", default)]
    pub filename_pattern: Option<String>,
    #[serde(rename = "requiredSections", default)]
    pub required_sections: Vec<String>,
    #[serde(rename = "allowedSections", default)]
    pub allowed_sections: Option<Vec<String>>,
    #[serde(rename = "sectionOrder", default)]
    pub section_order: Option<Vec<String>>,
    #[serde(rename = "requiredMetadata", default)]
    pub required_metadata: Vec<String>,
    #[serde(rename = "allowedStatuses", default)]
    pub allowed_statuses: Option<Vec<String>>,
    #[serde(rename = "statusTransitions", default)]
    pub status_transitions: Option<std::collections::BTreeMap<String, Vec<String>>>,
    #[serde(rename = "uniqueIds", default)]
    pub unique_ids: bool,
    #[serde(rename = "allowEmptySections", default = "default_true")]
    pub allow_empty_sections: bool,
    #[serde(rename = "sectionAliases", default)]
    pub section_aliases: std::collections::BTreeMap<String, Vec<String>>,
    /// Banned placeholder tokens. `None` (missing/null) means the built-in
    /// defaults; `Some([])` explicitly disables the check. This distinction
    /// keeps "unset" from silently meaning the same as "disabled".
    #[serde(rename = "bannedPlaceholders", default)]
    pub banned_placeholders: Option<Vec<String>>,
    #[serde(rename = "idPattern", default)]
    pub id_pattern: Option<String>,
    /// Archive separation (ADR 0006). Documents of a `historical: true`
    /// type keep every structure check but are exempt from
    /// `valueAssertions` (and the ADR 0007 orphan check).
    #[serde(default)]
    pub historical: bool,
}

fn default_true() -> bool {
    true
}

/// Built-in default banned placeholder tokens, used when a documentType
/// omits `bannedPlaceholders` (`None` = missing/null). `Some([])`
/// explicitly disables the check and is NOT equal to these defaults.
///
/// The single canonical spelling lives here so check-time enforcement
/// and trusted-contract comparison expand `None` identically. Matching
/// stays engine-defined (ASCII-alpha tokens match case-insensitively on
/// word boundaries; anything else matches exactly).
///
/// Lane C owns this list for evasion comparison; check-time enforcement
/// adopts the same function in a supervisor-wired follow-up.
pub fn default_banned_placeholders() -> Vec<String> {
    vec![
        "TODO".to_string(),
        "TBD".to_string(),
        "FIXME".to_string(),
        "XXX".to_string(),
        "未記入".to_string(),
        "後で記載".to_string(),
        "後で書く".to_string(),
    ]
}

/// Canonical comparison key for a banned-placeholder token, mirroring the
/// engine matching rule in `documentation-analyzer::rules`
/// (`contains_placeholder`): a token composed entirely of ASCII letters
/// matches case-insensitively on word boundaries, so its key is the
/// ASCII-lowercased form; every other token (digits, symbols, non-ASCII,
/// empty) matches exactly, so its key is the token unchanged. Evasion
/// comparison must key both sides with this function -- never a blanket
/// lowercase -- or case-only swaps of exact-match tokens compare silent
/// while enforcement differs.
///
/// Lane C owns this definition for evasion comparison; check-time
/// enforcement adopts the same function in a supervisor-wired follow-up.
/// The token lists on both sides are identical today (rules.rs expands
/// `None` via `default_banned_placeholders` from this crate), so adopting
/// the shared key changes no check-time behavior.
pub fn placeholder_key(token: &str) -> String {
    if token.chars().all(|c| c.is_ascii_alphabetic()) {
        token.to_ascii_lowercase()
    } else {
        token.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequirement {
    pub id: String,
    pub when: ChangeWhen,
    pub require: ChangeRequire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeWhen {
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequire {
    #[serde(rename = "documentType", default)]
    pub document_type: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub change: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedConfig {
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionEntry {
    #[serde(rename = "diagnosticId")]
    pub diagnostic_id: String,
    pub path: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverDocumentationConfig {
    #[serde(rename = "maxBytesPerDocument", default)]
    pub max_bytes_per_document: Option<u64>,
    #[serde(rename = "maxSectionsPerDocument", default)]
    pub max_sections_per_document: Option<usize>,
    #[serde(rename = "maxAddedDocuments", default)]
    pub max_added_documents: Option<usize>,
    #[serde(rename = "allowedDocumentTypes", default)]
    pub allowed_document_types: Option<Vec<String>>,
}

/// A value-level consistency assertion (ADR 0006): a scalar owned by a
/// structured in-repo source file must equal the regex-captured claim in
/// prose. Loader + validation only; comparison semantics are Lane D.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueAssertion {
    pub id: String,
    pub source: ValueSource,
    pub claim: ValueClaim,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueSource {
    pub file: String,
    pub pointer: String,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueClaim {
    #[serde(rename = "documentType")]
    pub document_type: String,
    pub pattern: String,
    #[serde(rename = "match", default = "default_claim_match")]
    pub match_: String,
}

fn default_claim_match() -> String {
    "every".to_string()
}

/// Freshness policy (ADR 0007): image existence + orphan-document
/// reachability. "Freshness" means reachability and existence, not age.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessConfig {
    #[serde(rename = "checkImages", default)]
    pub check_images: bool,
    #[serde(rename = "orphanDocuments", default)]
    pub orphan_documents: OrphanDocumentsConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanDocumentsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "entryPoints", default = "default_entry_points")]
    pub entry_points: Vec<String>,
}

impl Default for OrphanDocumentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            entry_points: default_entry_points(),
        }
    }
}

fn default_entry_points() -> Vec<String> {
    vec!["README.md".to_string()]
}

/// A Markdown table selected as a structured-data source (ADR 0010).
/// Selection is by `documentType` plus the enclosing section `heading`; the
/// heading must identify exactly one table (ambiguous or missing selections
/// fail closed at check time).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkdownTable {
    pub id: String,
    #[serde(rename = "documentType")]
    pub document_type: String,
    pub heading: String,
    /// Optional repository-relative document path that narrows selection.
    /// Literal path only; when absent the heading must be unique across all
    /// documents of the documentType.
    #[serde(default)]
    pub document: Option<String>,
    /// Column whose values must be unique and non-empty across rows.
    #[serde(rename = "keyColumn", default)]
    pub key_column: Option<String>,
    /// Columns that must exist in the header (presence only; use
    /// `columns.<name>.required` for non-empty cells).
    #[serde(rename = "requiredColumns", default)]
    pub required_columns: Vec<String>,
    /// Per-column value constraints, keyed by header name.
    #[serde(default)]
    pub columns: std::collections::BTreeMap<String, ColumnConstraint>,
    /// Optional ISO-date column pair (`YYYY-MM-DD`). When both cells of a
    /// row parse as dates, the actual date must not precede the planned date.
    /// Both columns must be declared together.
    #[serde(rename = "plannedColumn", default)]
    pub planned_column: Option<String>,
    #[serde(rename = "actualColumn", default)]
    pub actual_column: Option<String>,
}

/// Value constraint for one table column. An empty cell is always reported
/// when `required` is set; `pattern` is a Rust regex searched (not implicitly
/// anchored) against the trimmed cell, and `enum` is an exact match against
/// the trimmed cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnConstraint {
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(rename = "enum", default)]
    pub allowed_values: Option<Vec<String>>,
    #[serde(default)]
    pub required: bool,
    /// Ordered state names for this column, weakest first and strongest last
    /// (e.g. `["DRAFT", "REVIEWED", "VERIFIED"]`). A state outside the list
    /// is a DOC304. When `enum` is also configured every enum state must be
    /// ranked. `tableComparisons[].compare: at-least` needs this on both
    /// sides of the mapped column.
    #[serde(rename = "stateRank", default)]
    pub state_rank: Option<Vec<String>>,
}

/// Comparison mode for one mapped column. `Exact` is the original behaviour
/// (values must be equal). `AtLeast` requires the transcription state's rank
/// to be greater than or equal to the canonical state's rank: a weaker state
/// can never satisfy a stronger claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompareMode {
    #[default]
    Exact,
    AtLeast,
}

/// One side of a table comparison, identified by a `markdownTables` id.
/// `keyColumn` defaults to that table's own `keyColumn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonTableRef {
    pub table: String,
    #[serde(rename = "keyColumn", default)]
    pub key_column: Option<String>,
}

/// Canonical-vs-transcription comparison (ADR 0010). `columns` maps a
/// canonical column name to the transcription column that must repeat it; only
/// the mapped columns are compared (never the whole row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableComparison {
    pub id: String,
    pub canonical: ComparisonTableRef,
    pub transcription: ComparisonTableRef,
    pub columns: std::collections::BTreeMap<String, String>,
    /// When true, every canonical key must appear in the transcription, and a
    /// transcription key absent from the canonical table is reported. When
    /// false (default), only keys present on both sides are compared, so a
    /// document that merely references the canonical table is not forced to
    /// transcribe values.
    #[serde(rename = "requireValue", default)]
    pub require_value: bool,
    /// Per-mapped-column comparison mode, keyed by canonical column name.
    /// An absent entry means `exact`. `at-least` is only valid when both the
    /// canonical and the transcription column declare `stateRank`.
    #[serde(default)]
    pub compare: std::collections::BTreeMap<String, CompareMode>,
}

/// One table/column address used by ID traceability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdColumnRef {
    pub table: String,
    pub column: String,
}

/// One or many definition sources. The single-object form is the original
/// contract and keeps working unchanged; the array form lets an ID registry
/// be split across several tables. Empty arrays and duplicate table/column
/// pairs are load errors, never silently merged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IdColumnRefs {
    One(IdColumnRef),
    Many(Vec<IdColumnRef>),
}

impl IdColumnRefs {
    pub fn as_slice(&self) -> &[IdColumnRef] {
        match self {
            IdColumnRefs::One(r) => std::slice::from_ref(r),
            IdColumnRefs::Many(rs) => rs,
        }
    }
}

/// How reference cells are read (DOC-F04). `Exact` is the original behaviour:
/// the whole trimmed cell is one reference value. `Extract` scans the cell for
/// the ID grammar in ADR 0011 and is opt-in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReferenceMode {
    #[default]
    Exact,
    Extract,
}

/// Opt-in reference-cell parsing (DOC-F03/F04). Absent means the original
/// exact-cell behaviour with no range expansion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceParsing {
    #[serde(default)]
    pub mode: ReferenceMode,
    /// Expand finite `X-001〜X-005` / `X-001〜005` ranges (DOC-F03).
    /// Default off; the one-range limit is fixed at 1,000 IDs.
    #[serde(rename = "expandRanges", default)]
    pub expand_ranges: bool,
}

/// Explicit prefix scope for ID references (DOC-F05). When present, a
/// reference prefix must be listed in `include` or `exclude`; anything else is
/// an unknown-prefix error. Never inferred from the definition registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixScope {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// ID definition/reference traceability (ADR 0010): values in `definitions`
/// form the registry; every value in `references` must be registered. With
/// `requireComplete`, every defined ID must also be referenced at least once.
/// Range notation is only expanded when `referenceParsing.expandRanges` is
/// explicitly enabled; otherwise a range-looking cell is a literal ID and
/// fails closed unless it is literally defined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdTraceability {
    pub id: String,
    pub definitions: IdColumnRefs,
    pub references: Vec<IdColumnRef>,
    #[serde(rename = "requireComplete", default)]
    pub require_complete: bool,
    /// Opt-in extraction/range settings (DOC-F03/F04).
    #[serde(rename = "referenceParsing", default)]
    pub reference_parsing: Option<ReferenceParsing>,
    /// Opt-in explicit prefix scope (DOC-F05).
    #[serde(rename = "prefixScope", default)]
    pub prefix_scope: Option<PrefixScope>,
}

/// The ID prefix grammar shared by the contract and the analyzer
/// (ADR 0011): an ASCII letter followed by ASCII letters, digits or `_`.
/// A project's concrete prefixes are never hard-coded here.
pub fn is_valid_id_prefix(prefix: &str) -> bool {
    let mut chars = prefix.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Infer a source format from the file extension. Returns `None` for
/// unknown (or missing) extensions so the caller can fail closed.
fn infer_source_format(file: &str) -> Option<&'static str> {
    let ext = Path::new(file).extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "json" => Some("json"),
        "yaml" | "yml" => Some("yaml"),
        _ => None,
    }
}

/// Reject globs that could escape the repository root.
fn reject_unsafe_pattern(where_: &str, p: &str) -> Result<(), ContractError> {
    if p.contains("..") || p.starts_with('/') || p.starts_with("\\") {
        return Err(ContractError::Invalid(format!(
            "{where_} pattern '{p}' must be relative and must not contain '..'"
        )));
    }
    if Path::new(p).is_absolute() {
        return Err(ContractError::Invalid(format!(
            "{where_} pattern '{p}' must be a relative glob"
        )));
    }
    Ok(())
}

impl Contract {
    pub fn document_type(&self, name: &str) -> Option<&DocumentType> {
        self.document_types.iter().find(|d| d.name == name)
    }
}

/// Load a contract file from disk.
pub fn load_contract(path: &Path) -> Result<Contract, ContractError> {
    let text = std::fs::read_to_string(path).map_err(|source| ContractError::Read {
        path: path.display().to_string(),
        source,
    })?;
    let contract: Contract = serde_json::from_str(&text)?;
    validate_contract(&contract)?;
    Ok(contract)
}

/// Validate semantic constraints. Never silently ignore bad config.
pub fn validate_contract(contract: &Contract) -> Result<(), ContractError> {
    if contract.schema_version == 0 || contract.schema_version > 1 {
        return Err(ContractError::Invalid(format!(
            "unsupported schemaVersion {} (expected 1)",
            contract.schema_version
        )));
    }
    if contract.document_types.is_empty() {
        return Err(ContractError::Invalid(
            "documentTypes must not be empty".to_string(),
        ));
    }
    {
        let mut seen = std::collections::HashSet::new();
        for dt in &contract.document_types {
            if !seen.insert(dt.name.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate documentType name '{}'",
                    dt.name
                )));
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for cr in &contract.change_requirements {
            if !seen.insert(cr.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate changeRequirement id '{}'",
                    cr.id
                )));
            }
        }
    }
    for dt in &contract.document_types {
        if dt.name.trim().is_empty() {
            return Err(ContractError::Invalid(
                "documentType.name must not be empty".to_string(),
            ));
        }
        if dt.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "documentType '{}' must declare at least one paths entry",
                dt.name
            )));
        }
        for p in dt.paths.iter().chain(dt.exclude.iter()) {
            if p.trim().is_empty() {
                return Err(ContractError::Invalid(format!(
                    "documentType '{}' contains an empty glob pattern",
                    dt.name
                )));
            }
            reject_unsafe_pattern(&format!("documentType '{}'", dt.name), p)?;
            glob::Pattern::new(p).map_err(|e| {
                ContractError::Invalid(format!(
                    "documentType '{}' has invalid glob '{p}': {e}",
                    dt.name
                ))
            })?;
        }
        for key in ["filenamePattern", "idPattern"] {
            let pat = if key == "filenamePattern" {
                dt.filename_pattern.as_ref()
            } else {
                dt.id_pattern.as_ref()
            };
            if let Some(pat) = pat {
                regex::Regex::new(pat).map_err(|e| {
                    ContractError::Invalid(format!(
                        "documentType '{}' has invalid {key} '{pat}': {e}",
                        dt.name
                    ))
                })?;
            }
        }
        if let Some(order) = &dt.section_order {
            for s in order {
                let known = dt.required_sections.iter().any(|r| r == s)
                    || dt.allowed_sections.as_ref().is_some_and(|a| a.contains(s));
                if !known && dt.allowed_sections.is_some() {
                    return Err(ContractError::Invalid(format!(
                        "documentType '{}' sectionOrder entry '{s}' is not in requiredSections/allowedSections",
                        dt.name
                    )));
                }
            }
        }
        if let Some(transitions) = &dt.status_transitions {
            if let Some(allowed) = &dt.allowed_statuses {
                for (from, tos) in transitions {
                    if !allowed.contains(from) {
                        return Err(ContractError::Invalid(format!(
                            "documentType '{}' transition source '{from}' is not an allowedStatus",
                            dt.name
                        )));
                    }
                    for to in tos {
                        if !allowed.contains(to) {
                            return Err(ContractError::Invalid(format!(
                                "documentType '{}' transition target '{to}' is not an allowedStatus",
                                dt.name
                            )));
                        }
                    }
                }
            }
        }
    }
    for cr in &contract.change_requirements {
        if cr.id.trim().is_empty() {
            return Err(ContractError::Invalid(
                "changeRequirements[].id must not be empty".to_string(),
            ));
        }
        if cr.when.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "changeRequirement '{}' must declare when.paths",
                cr.id
            )));
        }
        for p in cr.when.paths.iter().chain(cr.require.paths.iter()) {
            if p.trim().is_empty() {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid path pattern '{p}'",
                    cr.id
                )));
            }
            reject_unsafe_pattern(&format!("changeRequirement '{}'", cr.id), p)?;
            glob::Pattern::new(p).map_err(|e| {
                ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid glob '{p}': {e}",
                    cr.id
                ))
            })?;
        }
        if cr.require.document_type.is_none() && cr.require.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "changeRequirement '{}' must declare require.documentType or require.paths",
                cr.id
            )));
        }
        match cr.require.change.as_str() {
            "added" | "modified" | "added-or-modified" => {}
            other => {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid change '{other}'",
                    cr.id
                )));
            }
        }
        if let Some(name) = &cr.require.document_type {
            if contract.document_type(name).is_none() {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' references unknown documentType '{name}'",
                    cr.id
                )));
            }
        }
    }
    for p in &contract.protected.paths {
        if p.trim().is_empty() {
            return Err(ContractError::Invalid(format!(
                "protected.paths contains invalid pattern '{p}'"
            )));
        }
        reject_unsafe_pattern("protected.paths", p)?;
        glob::Pattern::new(p)
            .map_err(|e| ContractError::Invalid(format!("invalid protected glob '{p}': {e}")))?;
    }
    {
        let mut seen = std::collections::HashSet::new();
        for p in &contract.protected.paths {
            if !seen.insert(p.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate protected.paths entry '{p}'"
                )));
            }
        }
    }
    if let Some(over_doc) = &contract.over_documentation {
        if let Some(allowed) = &over_doc.allowed_document_types {
            for name in allowed {
                if contract.document_type(name).is_none() {
                    return Err(ContractError::Invalid(format!(
                        "overDocumentation.allowedDocumentTypes references unknown documentType '{name}'"
                    )));
                }
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for a in &contract.value_assertions {
            if !seen.insert(a.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate valueAssertion id '{}'",
                    a.id
                )));
            }
        }
    }
    for a in &contract.value_assertions {
        if a.id.trim().is_empty() {
            return Err(ContractError::Invalid(
                "valueAssertions[].id must not be empty".to_string(),
            ));
        }
        if a.source.file.trim().is_empty() {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' source.file must not be empty",
                a.id
            )));
        }
        reject_unsafe_pattern(
            &format!("valueAssertion '{}' source.file", a.id),
            &a.source.file,
        )?;
        if a.source
            .file
            .chars()
            .any(|ch| matches!(ch, '*' | '?' | '[' | '{'))
        {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' source.file '{}' must be a literal path, not a glob",
                a.id, a.source.file
            )));
        }
        if a.source.pointer.is_empty() {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' source.pointer must not be empty (the empty pointer is rejected)",
                a.id
            )));
        }
        if !a.source.pointer.starts_with('/') {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' source.pointer '{}' must be a JSON pointer starting with '/'",
                a.id, a.source.pointer
            )));
        }
        match a.source.format.as_deref() {
            None => {
                if infer_source_format(&a.source.file).is_none() {
                    return Err(ContractError::Invalid(format!(
                        "valueAssertion '{}' source.file '{}' has an unknown extension and no explicit source.format (expected 'json' or 'yaml')",
                        a.id, a.source.file
                    )));
                }
            }
            Some("json") | Some("yaml") => {}
            Some("toml") => {
                return Err(ContractError::Invalid(format!(
                    "valueAssertion '{}' source.format 'toml' is reserved and not implemented",
                    a.id
                )));
            }
            Some(other) => {
                return Err(ContractError::Invalid(format!(
                    "valueAssertion '{}' has invalid source.format '{other}' (expected 'json' or 'yaml')",
                    a.id
                )));
            }
        }
        if contract.document_type(&a.claim.document_type).is_none() {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' references unknown documentType '{}'",
                a.id, a.claim.document_type
            )));
        }
        let re = regex::Regex::new(&a.claim.pattern).map_err(|e| {
            ContractError::Invalid(format!(
                "valueAssertion '{}' has invalid claim.pattern '{}': {e}",
                a.id, a.claim.pattern
            ))
        })?;
        if re.captures_len() != 2 {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' claim.pattern must contain exactly one capture group",
                a.id
            )));
        }
        if a.claim.match_ != "every" {
            return Err(ContractError::Invalid(format!(
                "valueAssertion '{}' has invalid claim.match '{}' (expected 'every')",
                a.id, a.claim.match_
            )));
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for table in &contract.markdown_tables {
            if table.id.trim().is_empty() {
                return Err(ContractError::Invalid(
                    "markdownTables[].id must not be empty".to_string(),
                ));
            }
            if !seen.insert(table.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate markdownTable id '{}'",
                    table.id
                )));
            }
            if contract.document_type(&table.document_type).is_none() {
                return Err(ContractError::Invalid(format!(
                    "markdownTable '{}' references unknown documentType '{}'",
                    table.id, table.document_type
                )));
            }
            if table.heading.trim().is_empty() {
                return Err(ContractError::Invalid(format!(
                    "markdownTable '{}' heading must not be empty",
                    table.id
                )));
            }
            if table
                .key_column
                .as_deref()
                .is_some_and(|c| c.trim().is_empty())
            {
                return Err(ContractError::Invalid(format!(
                    "markdownTable '{}' keyColumn must not be empty",
                    table.id
                )));
            }
            if let Some(path) = &table.document {
                if path.trim().is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' document must not be empty",
                        table.id
                    )));
                }
                reject_unsafe_pattern(&format!("markdownTable '{}' document", table.id), path)?;
                if path.chars().any(|ch| matches!(ch, '*' | '?' | '[' | '{')) {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' document '{}' must be a literal path, not a glob",
                        table.id, path
                    )));
                }
            }
            let mut columns = std::collections::HashSet::new();
            for name in &table.required_columns {
                if name.trim().is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' requiredColumns contains an empty name",
                        table.id
                    )));
                }
                if !columns.insert(name.as_str()) {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' repeats required column '{}'",
                        table.id, name
                    )));
                }
            }
            for (name, constraint) in &table.columns {
                if name.trim().is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' column constraint has an empty column name",
                        table.id
                    )));
                }
                if let Some(pattern) = &constraint.pattern {
                    regex::Regex::new(pattern).map_err(|e| {
                        ContractError::Invalid(format!(
                            "markdownTable '{}' column '{}' has invalid pattern '{}': {e}",
                            table.id, name, pattern
                        ))
                    })?;
                }
                if let Some(values) = &constraint.allowed_values {
                    if values.is_empty() {
                        return Err(ContractError::Invalid(format!(
                            "markdownTable '{}' column '{}' enum must not be empty",
                            table.id, name
                        )));
                    }
                    let mut unique = std::collections::HashSet::new();
                    for v in values {
                        if !unique.insert(v.as_str()) {
                            return Err(ContractError::Invalid(format!(
                                "markdownTable '{}' column '{}' enum repeats '{}'",
                                table.id, name, v
                            )));
                        }
                    }
                }
                if let Some(rank) = &constraint.state_rank {
                    if rank.is_empty() {
                        return Err(ContractError::Invalid(format!(
                            "markdownTable '{}' column '{}' stateRank must not be empty",
                            table.id, name
                        )));
                    }
                    let mut unique = std::collections::HashSet::new();
                    for state in rank {
                        if state.trim().is_empty() {
                            return Err(ContractError::Invalid(format!(
                                "markdownTable '{}' column '{}' stateRank contains an empty state",
                                table.id, name
                            )));
                        }
                        if !unique.insert(state.as_str()) {
                            return Err(ContractError::Invalid(format!(
                                "markdownTable '{}' column '{}' stateRank repeats state '{}'",
                                table.id, name, state
                            )));
                        }
                    }
                    if let Some(values) = &constraint.allowed_values {
                        if let Some(unranked) = values.iter().find(|v| !unique.contains(v.as_str()))
                        {
                            return Err(ContractError::Invalid(format!(
                                "markdownTable '{}' column '{}' enum state '{}' is not listed in stateRank",
                                table.id, name, unranked
                            )));
                        }
                    }
                }
            }
            match (&table.planned_column, &table.actual_column) {
                (None, None) => {}
                (Some(planned), Some(actual)) => {
                    if planned.trim().is_empty() || actual.trim().is_empty() {
                        return Err(ContractError::Invalid(format!(
                            "markdownTable '{}' plannedColumn/actualColumn must not be empty",
                            table.id
                        )));
                    }
                    if planned.trim() == actual.trim() {
                        return Err(ContractError::Invalid(format!(
                            "markdownTable '{}' plannedColumn and actualColumn must be different columns",
                            table.id
                        )));
                    }
                }
                _ => {
                    return Err(ContractError::Invalid(format!(
                        "markdownTable '{}' must declare plannedColumn and actualColumn together",
                        table.id
                    )));
                }
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for cmp in &contract.table_comparisons {
            if cmp.id.trim().is_empty() {
                return Err(ContractError::Invalid(
                    "tableComparisons[].id must not be empty".to_string(),
                ));
            }
            if !seen.insert(cmp.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate tableComparison id '{}'",
                    cmp.id
                )));
            }
            for (side_name, side) in [
                ("canonical", &cmp.canonical),
                ("transcription", &cmp.transcription),
            ] {
                let Some(table) = contract.markdown_tables.iter().find(|t| t.id == side.table)
                else {
                    return Err(ContractError::Invalid(format!(
                        "tableComparison '{}' {side_name} references unknown markdownTable '{}'",
                        cmp.id, side.table
                    )));
                };
                if side.key_column.is_none() && table.key_column.is_none() {
                    return Err(ContractError::Invalid(format!(
                        "tableComparison '{}' {side_name} has no keyColumn and markdownTable '{}' declares none",
                        cmp.id, side.table
                    )));
                }
                if side
                    .key_column
                    .as_deref()
                    .is_some_and(|c| c.trim().is_empty())
                {
                    return Err(ContractError::Invalid(format!(
                        "tableComparison '{}' {side_name} keyColumn must not be empty",
                        cmp.id
                    )));
                }
            }
            if cmp.columns.is_empty() {
                return Err(ContractError::Invalid(format!(
                    "tableComparison '{}' columns must not be empty",
                    cmp.id
                )));
            }
            for (from, to) in &cmp.columns {
                if from.trim().is_empty() || to.trim().is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "tableComparison '{}' columns contains an empty column name",
                        cmp.id
                    )));
                }
            }
            for (from, mode) in &cmp.compare {
                let Some(to) = cmp.columns.get(from) else {
                    return Err(ContractError::Invalid(format!(
                        "tableComparison '{}' compare column '{}' is not mapped in columns",
                        cmp.id, from
                    )));
                };
                if *mode == CompareMode::AtLeast {
                    let rank_of = |table_id: &str, column: &str| {
                        contract
                            .markdown_tables
                            .iter()
                            .find(|t| t.id == table_id)
                            .and_then(|t| {
                                t.columns
                                    .iter()
                                    .find(|(name, _)| name.trim() == column.trim())
                                    .and_then(|(_, c)| c.state_rank.as_ref())
                            })
                    };
                    if rank_of(&cmp.canonical.table, from).is_none()
                        || rank_of(&cmp.transcription.table, to).is_none()
                    {
                        return Err(ContractError::Invalid(format!(
                            "tableComparison '{}' compare column '{}' uses 'at-least' but stateRank is not declared on both '{}.{}' and '{}.{}'",
                            cmp.id, from, cmp.canonical.table, from, cmp.transcription.table, to
                        )));
                    }
                    // Ranks are positions, so two different vocabularies make
                    // the comparison meaningless (or a false pass). Require
                    // the identical list on both sides.
                    let canonical_rank =
                        rank_of(&cmp.canonical.table, from).expect("checked above");
                    let transcription_rank =
                        rank_of(&cmp.transcription.table, to).expect("checked above");
                    if canonical_rank != transcription_rank {
                        return Err(ContractError::Invalid(format!(
                            "tableComparison '{}' compare column '{}' uses 'at-least' but the stateRank vocabularies differ: '{}.{}' is {:?}, '{}.{}' is {:?}",
                            cmp.id,
                            from,
                            cmp.canonical.table,
                            from,
                            canonical_rank,
                            cmp.transcription.table,
                            to,
                            transcription_rank
                        )));
                    }
                }
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for trace in &contract.id_traceability {
            if trace.id.trim().is_empty() {
                return Err(ContractError::Invalid(
                    "idTraceability[].id must not be empty".to_string(),
                ));
            }
            if !seen.insert(trace.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate idTraceability id '{}'",
                    trace.id
                )));
            }
            if trace.references.is_empty() {
                return Err(ContractError::Invalid(format!(
                    "idTraceability '{}' references must not be empty",
                    trace.id
                )));
            }
            let defs = trace.definitions.as_slice();
            if defs.is_empty() {
                return Err(ContractError::Invalid(format!(
                    "idTraceability '{}' definitions must not be empty",
                    trace.id
                )));
            }
            {
                let mut seen = std::collections::HashSet::new();
                for d in defs {
                    if !seen.insert((d.table.as_str(), d.column.as_str())) {
                        return Err(ContractError::Invalid(format!(
                            "idTraceability '{}' repeats definition '{}.{}'",
                            trace.id, d.table, d.column
                        )));
                    }
                }
            }
            for (role, col) in defs
                .iter()
                .map(|d| ("definitions", d))
                .chain(trace.references.iter().map(|r| ("references", r)))
            {
                if col.column.trim().is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "idTraceability '{}' {role} column must not be empty",
                        trace.id
                    )));
                }
                if !contract.markdown_tables.iter().any(|t| t.id == col.table) {
                    return Err(ContractError::Invalid(format!(
                        "idTraceability '{}' {role} references unknown markdownTable '{}'",
                        trace.id, col.table
                    )));
                }
            }
            if let Some(scope) = &trace.prefix_scope {
                if scope.include.is_empty() {
                    return Err(ContractError::Invalid(format!(
                        "idTraceability '{}' prefixScope.include must not be empty",
                        trace.id
                    )));
                }
                for (role, prefixes) in [("include", &scope.include), ("exclude", &scope.exclude)] {
                    let mut seen = std::collections::HashSet::new();
                    for prefix in prefixes {
                        if !is_valid_id_prefix(prefix) {
                            return Err(ContractError::Invalid(format!(
                                "idTraceability '{}' prefixScope.{role} has invalid prefix '{}' (expected [A-Za-z][A-Za-z0-9_]*)",
                                trace.id, prefix
                            )));
                        }
                        if !seen.insert(prefix.as_str()) {
                            return Err(ContractError::Invalid(format!(
                                "idTraceability '{}' prefixScope.{role} repeats prefix '{}'",
                                trace.id, prefix
                            )));
                        }
                    }
                }
                if let Some(dup) = scope.include.iter().find(|p| scope.exclude.contains(p)) {
                    return Err(ContractError::Invalid(format!(
                        "idTraceability '{}' prefixScope lists prefix '{}' in both include and exclude",
                        trace.id, dup
                    )));
                }
            }
        }
    }
    if let Some(fresh) = &contract.freshness {
        if fresh.orphan_documents.enabled {
            if fresh.orphan_documents.entry_points.is_empty() {
                return Err(ContractError::Invalid(
                    "freshness.orphanDocuments.entryPoints must not be empty when enabled"
                        .to_string(),
                ));
            }
            for ep in &fresh.orphan_documents.entry_points {
                if ep.trim().is_empty() {
                    return Err(ContractError::Invalid(
                        "freshness.orphanDocuments.entryPoints contains an empty path".to_string(),
                    ));
                }
                reject_unsafe_pattern("freshness.orphanDocuments.entryPoints", ep)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Contract {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "adr",
                "paths": ["docs/adr/*.md"],
                "filenamePattern": "^[0-9]{4}-[a-z0-9-]+\\.md$",
                "requiredMetadata": ["id", "status", "date"],
                "requiredSections": ["Context", "Decision"],
                "allowedStatuses": ["proposed", "accepted"],
                "uniqueIds": true,
                "allowEmptySections": false
            }]
        }))
        .unwrap()
    }

    #[test]
    fn accepts_valid_contract() {
        assert!(validate_contract(&sample()).is_ok());
    }

    #[test]
    fn rejects_unknown_fields() {
        let err: Result<Contract, _> =
            serde_json::from_str(r#"{"schemaVersion":1,"documentTypes":[],"bogusField":1}"#);
        assert!(err.is_err());
    }

    #[test]
    fn rejects_bad_regex() {
        let mut c = sample();
        c.document_types[0].filename_pattern = Some("([".to_string());
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn rejects_path_traversal_pattern() {
        let mut c = sample();
        c.document_types[0].paths = vec!["../secret/*.md".to_string()];
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn rejects_duplicate_document_type_names() {
        let mut c = sample();
        c.document_types.push(c.document_types[0].clone());
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("duplicate documentType"), "unexpected: {err}");
    }

    #[test]
    fn rejects_duplicate_change_requirement_ids() {
        let mut c = sample();
        c.change_requirements = vec![
            serde_json::from_value(serde_json::json!({
                "id": "req",
                "when": { "paths": ["src/*.rs"] },
                "require": { "documentType": "adr", "change": "added" }
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "id": "req",
                "when": { "paths": ["src/*.rs"] },
                "require": { "documentType": "adr", "change": "added" }
            }))
            .unwrap(),
        ];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(
            err.contains("duplicate changeRequirement"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn rejects_unknown_change_require_document_type() {
        let mut c = sample();
        c.change_requirements = vec![serde_json::from_value(serde_json::json!({
            "id": "req",
            "when": { "paths": ["src/*.rs"] },
            "require": { "documentType": "missing", "change": "added" }
        }))
        .unwrap()];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("unknown documentType"), "unexpected: {err}");
    }

    #[test]
    fn rejects_unknown_over_documentation_document_type() {
        let mut c = sample();
        c.over_documentation = Some(
            serde_json::from_value(serde_json::json!({
                "allowedDocumentTypes": ["missing"]
            }))
            .unwrap(),
        );
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("allowedDocumentTypes"), "unexpected: {err}");
    }

    fn valid_assertion() -> serde_json::Value {
        serde_json::json!({
            "id": "api-version",
            "source": { "file": "api/openapi.json", "pointer": "/info/version" },
            "claim": {
                "documentType": "adr",
                "pattern": "API version:\\s*([0-9]+\\.[0-9]+\\.[0-9]+)"
            }
        })
    }

    fn contract_with_assertions(assertions: serde_json::Value) -> Contract {
        let mut c = sample();
        c.value_assertions = serde_json::from_value(assertions).unwrap();
        c
    }

    #[test]
    fn accepts_valid_value_assertions_and_freshness() {
        let mut c = contract_with_assertions(serde_json::json!([
            valid_assertion(),
            {
                "id": "flag-default",
                "source": { "file": "config/defaults.yaml", "pointer": "/feature/on", "format": "yaml" },
                "claim": { "documentType": "adr", "pattern": "enabled: (true|false)", "match": "every" }
            }
        ]));
        c.document_types[0].historical = true;
        c.freshness = Some(
            serde_json::from_value(serde_json::json!({
                "checkImages": true,
                "orphanDocuments": { "enabled": true, "entryPoints": ["README.md"] }
            }))
            .unwrap(),
        );
        assert!(validate_contract(&c).is_ok());
    }

    #[test]
    fn assertion_match_defaults_to_every_and_format_inferred() {
        let c = contract_with_assertions(serde_json::json!([valid_assertion()]));
        assert_eq!(c.value_assertions[0].claim.match_, "every");
        assert!(c.value_assertions[0].source.format.is_none());
        assert!(validate_contract(&c).is_ok());
        // `.yml` also infers to yaml.
        let mut c2 = c.clone();
        c2.value_assertions[0].source.file = "config/a.yml".to_string();
        assert!(validate_contract(&c2).is_ok());
    }

    #[test]
    fn rejects_duplicate_value_assertion_ids() {
        let c = contract_with_assertions(serde_json::json!([valid_assertion(), valid_assertion()]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(
            err.contains("duplicate valueAssertion"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn rejects_empty_value_assertion_id() {
        let mut v = valid_assertion();
        v["id"] = serde_json::json!("  ");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("valueAssertions[].id"), "unexpected: {err}");
    }

    #[test]
    fn rejects_unsafe_assertion_source_paths() {
        for file in ["../secret.json", "/abs/path.json", "docs/*.json"] {
            let mut v = valid_assertion();
            v["source"]["file"] = serde_json::json!(file);
            let c = contract_with_assertions(serde_json::json!([v]));
            let err = validate_contract(&c).unwrap_err().to_string();
            assert!(err.contains("source.file"), "{file}: unexpected: {err}");
        }
    }

    #[test]
    fn rejects_empty_and_relative_assertion_pointers() {
        for pointer in ["", "info/version"] {
            let mut v = valid_assertion();
            v["source"]["pointer"] = serde_json::json!(pointer);
            let c = contract_with_assertions(serde_json::json!([v]));
            let err = validate_contract(&c).unwrap_err().to_string();
            assert!(
                err.contains("source.pointer"),
                "{pointer:?}: unexpected: {err}"
            );
        }
    }

    #[test]
    fn rejects_unknown_extension_without_format() {
        let mut v = valid_assertion();
        v["source"]["file"] = serde_json::json!("Cargo.toml");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("unknown extension"), "unexpected: {err}");
    }

    #[test]
    fn rejects_reserved_toml_format() {
        let mut v = valid_assertion();
        v["source"]["file"] = serde_json::json!("Cargo.toml");
        v["source"]["format"] = serde_json::json!("toml");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("reserved"), "unexpected: {err}");
    }

    #[test]
    fn rejects_invalid_source_format() {
        let mut v = valid_assertion();
        v["source"]["format"] = serde_json::json!("xml");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("source.format"), "unexpected: {err}");
    }

    #[test]
    fn rejects_unknown_assertion_document_type() {
        let mut v = valid_assertion();
        v["claim"]["documentType"] = serde_json::json!("missing");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("unknown documentType"), "unexpected: {err}");
    }

    #[test]
    fn rejects_bad_or_wrong_arity_claim_patterns() {
        for pattern in ["([unclosed", "API version: [0-9]+", "(a)-(b)", "(a)(b)"] {
            let mut v = valid_assertion();
            v["claim"]["pattern"] = serde_json::json!(pattern);
            let c = contract_with_assertions(serde_json::json!([v]));
            let err = validate_contract(&c).unwrap_err().to_string();
            assert!(
                err.contains("claim.pattern"),
                "{pattern:?}: unexpected: {err}"
            );
        }
    }

    #[test]
    fn rejects_invalid_claim_match() {
        let mut v = valid_assertion();
        v["claim"]["match"] = serde_json::json!("any");
        let c = contract_with_assertions(serde_json::json!([v]));
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("claim.match"), "unexpected: {err}");
    }

    #[test]
    fn rejects_unknown_fields_in_new_objects() {
        let bad: Result<Contract, _> = serde_json::from_str(
            r#"{"schemaVersion":1,"documentTypes":[{"name":"adr","paths":["docs/*.md"]}],"valueAssertions":[{"id":"a","source":{"file":"a.json","pointer":"/b","bogus":1},"claim":{"documentType":"adr","pattern":"(x)"}}]}"#,
        );
        assert!(bad.is_err());
        let bad: Result<Contract, _> = serde_json::from_str(
            r#"{"schemaVersion":1,"documentTypes":[{"name":"adr","paths":["docs/*.md"]}],"freshness":{"bogus":true}}"#,
        );
        assert!(bad.is_err());
        let bad: Result<DocumentType, _> =
            serde_json::from_str(r#"{"name":"adr","paths":["docs/*.md"],"historical":"yes"}"#);
        assert!(bad.is_err());
    }

    #[test]
    fn historical_defaults_to_false_and_freshness_absent() {
        let c = sample();
        assert!(!c.document_types[0].historical);
        assert!(c.freshness.is_none());
        assert!(validate_contract(&c).is_ok());
    }

    #[test]
    fn freshness_entry_points_default_and_validation() {
        // Defaults: check off, orphan disabled, entry points README.md.
        let fresh: FreshnessConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(!fresh.check_images);
        assert!(!fresh.orphan_documents.enabled);
        assert_eq!(fresh.orphan_documents.entry_points, vec!["README.md"]);
        // Enabled with empty entry points is a load error.
        let mut c = sample();
        c.freshness = Some(
            serde_json::from_value(serde_json::json!({
                "orphanDocuments": { "enabled": true, "entryPoints": [] }
            }))
            .unwrap(),
        );
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("entryPoints"), "unexpected: {err}");
        // Disabled with empty entry points is fine (feature off).
        c.freshness = Some(
            serde_json::from_value(serde_json::json!({
                "orphanDocuments": { "enabled": false, "entryPoints": [] }
            }))
            .unwrap(),
        );
        assert!(validate_contract(&c).is_ok());
        // Unsafe entry points are rejected when enabled.
        c.freshness = Some(
            serde_json::from_value(serde_json::json!({
                "orphanDocuments": { "enabled": true, "entryPoints": ["../evil.md"] }
            }))
            .unwrap(),
        );
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn rejects_duplicate_protected_paths() {
        let mut c = sample();
        c.protected.paths = vec!["docs/locked.md".to_string(), "docs/locked.md".to_string()];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(
            err.contains("duplicate protected.paths"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn canonical_banned_placeholder_defaults_match_engine() {
        // Must stay identical to the check-time default list in
        // `documentation-analyzer::rules` (None = defaults enforced).
        assert_eq!(
            default_banned_placeholders(),
            vec![
                "TODO".to_string(),
                "TBD".to_string(),
                "FIXME".to_string(),
                "XXX".to_string(),
                "未記入".to_string(),
                "後で記載".to_string(),
                "後で書く".to_string(),
            ]
        );
    }

    #[test]
    fn missing_banned_placeholders_deserializes_to_none() {
        let dt: DocumentType =
            serde_json::from_value(serde_json::json!({"name": "g", "paths": ["docs/*.md"]}))
                .unwrap();
        assert!(dt.banned_placeholders.is_none());
    }

    #[test]
    fn placeholder_key_folds_ascii_alpha_only() {
        // ASCII-letters-only tokens match case-insensitively in the
        // engine, so their keys fold: TODO == todo.
        assert_eq!(placeholder_key("TODO"), placeholder_key("todo"));
        assert_eq!(placeholder_key("Todo"), "todo");
        // Tokens with symbols match exactly: TODO: != todo:.
        assert_ne!(placeholder_key("TODO:"), placeholder_key("todo:"));
        assert_eq!(placeholder_key("TODO:"), "TODO:");
        assert_eq!(placeholder_key("todo:"), "todo:");
        // Tokens with digits match exactly: FIXME1 != fixme1.
        assert_ne!(placeholder_key("FIXME1"), placeholder_key("fixme1"));
        assert_eq!(placeholder_key("FIXME1"), "FIXME1");
        // Non-ASCII tokens match exactly: folding is a no-op key-wise.
        assert_eq!(
            placeholder_key("\u{672a}\u{8a18}\u{5165}"),
            "\u{672a}\u{8a18}\u{5165}"
        );
        assert_ne!(
            placeholder_key("\u{672a}\u{8a18}\u{5165}"),
            placeholder_key("todo")
        );
        // Empty token: vacuous all-alpha in the engine; key is empty either way.
        assert_eq!(placeholder_key(""), "");
        // Mixed ASCII alphanumeric / underscore also match exactly.
        assert_ne!(placeholder_key("TODO_X"), placeholder_key("todo_x"));
        assert_ne!(placeholder_key("A1"), placeholder_key("a1"));
    }

    #[test]
    fn markdown_table_extensions_validate() {
        let base = serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{ "name": "req", "paths": ["docs/req.md"] }],
            "markdownTables": [{ "id": "t", "documentType": "req", "heading": "H", "keyColumn": "ID" }]
        });
        let with_trace = |definitions: serde_json::Value, document: serde_json::Value| {
            let mut c = base.clone();
            if !document.is_null() {
                c["markdownTables"][0]["document"] = document;
            }
            c["idTraceability"] = serde_json::json!([{
                "id": "a", "definitions": definitions,
                "references": [{ "table": "t", "column": "ID" }]
            }]);
            serde_json::from_value::<Contract>(c).expect("deserializes")
        };
        // Both the original single-object form and the array form validate.
        assert!(validate_contract(&with_trace(
            serde_json::json!({ "table": "t", "column": "ID" }),
            serde_json::Value::Null
        ))
        .is_ok());
        assert!(validate_contract(&with_trace(
            serde_json::json!([{ "table": "t", "column": "ID" }]),
            serde_json::Value::Null
        ))
        .is_ok());
        // An empty definition array is a load error, never an empty registry.
        let err = validate_contract(&with_trace(serde_json::json!([]), serde_json::Value::Null))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must not be empty"), "unexpected: {err}");
        // The same table/column pair twice is contradictory, not merged.
        let err = validate_contract(&with_trace(
            serde_json::json!([
                { "table": "t", "column": "ID" },
                { "table": "t", "column": "ID" }
            ]),
            serde_json::Value::Null,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("repeats definition"), "unexpected: {err}");
        // The document selector is a literal, in-repository path.
        for bad in ["docs/*.md", "../x.md", "/abs/x.md", "  "] {
            assert!(
                validate_contract(&with_trace(
                    serde_json::json!({ "table": "t", "column": "ID" }),
                    serde_json::json!(bad)
                ))
                .is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(validate_contract(&with_trace(
            serde_json::json!({ "table": "t", "column": "ID" }),
            serde_json::json!("docs/req.md")
        ))
        .is_ok());
    }
}
