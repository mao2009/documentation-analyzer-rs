//! Contract-driven Markdown table checks (ADR 0010).
//!
//! Three opt-in passes share one extraction foundation
//! (`markdown::ParsedMarkdown::tables`):
//!
//! - `check_markdown_tables` (DOC304): the selected table must exist
//!   unambiguously, its header must be well formed, required columns must be
//!   present, required cells non-empty, key values unique, and configured
//!   pattern/enum constraints must hold.
//! - `check_id_traceability` (DOC305): values in a definition column form the
//!   registry; every reference-column value must be registered, and with
//!   `requireComplete` every registered ID must be referenced.
//! - `check_table_comparisons` (DOC302): explicitly mapped columns of a
//!   transcription table must repeat the canonical table's values per key.
//!
//! Nothing here interprets natural language or decides whether a documented
//! status is *true*; the checks only compare declared structure and values.
//! An absent or empty contract section disables its pass entirely, so
//! existing contracts behave exactly as before.

use documentation_contract::{
    CompareMode, Contract, MarkdownTable, ReferenceMode, TableComparison,
};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{self, RefItem};
use crate::markdown::{normalize_heading, Table};
use crate::{AnalyzedDocument, Diagnostic, Severity};

/// A table that `select` resolved unambiguously, with its owning document.
struct Selected<'a> {
    doc: &'a AnalyzedDocument,
    table: &'a Table,
}

/// Resolve the unique table selected by `cfg`.
///
/// Selection is `documentType` plus enclosing section heading (whitespace
/// normalized, case-insensitive). Zero matches and multiple matches are both
/// errors: a configured target that cannot be identified is never a silent
/// pass. Callers that depend on another pass report nothing on `Err` because
/// `check_markdown_tables` already emitted DOC304 for every configured table.
fn select<'a>(
    cfg: &MarkdownTable,
    documents: &'a [AnalyzedDocument],
) -> Result<Selected<'a>, String> {
    let want = normalize_heading(&cfg.heading);
    let mut found: Vec<Selected<'a>> = Vec::new();
    for doc in documents {
        if doc.document_type.as_deref() != Some(cfg.document_type.as_str()) {
            continue;
        }
        if let Some(wanted_path) = &cfg.document {
            if doc.rel != *wanted_path {
                continue;
            }
        }
        for table in &doc.parsed.tables {
            if table.heading.as_deref().map(normalize_heading).as_deref() == Some(want.as_str()) {
                found.push(Selected { doc, table });
            }
        }
    }
    match found.len() {
        0 => Err(format!(
            "target table not found (documentType '{}', heading '{}'{} )",
            cfg.document_type,
            cfg.heading,
            cfg.document
                .as_ref()
                .map(|d| format!(", document '{d}'"))
                .unwrap_or_default()
        )),
        1 => Ok(found.pop().expect("one match")),
        n => Err(format!(
            "target table is ambiguous: {n} tables match documentType '{}', heading '{}'{}",
            cfg.document_type,
            cfg.heading,
            cfg.document
                .as_ref()
                .map(|d| format!(", document '{d}'"))
                .unwrap_or_default()
        )),
    }
}

/// Path used for diagnostics that are not tied to a located document: the
/// first document of the configured type, or `.` when the type is absent.
fn anchor_path(cfg: &MarkdownTable, documents: &[AnalyzedDocument]) -> String {
    documents
        .iter()
        .find(|d| d.document_type.as_deref() == Some(cfg.document_type.as_str()))
        .map(|d| d.rel.clone())
        .unwrap_or_else(|| ".".to_string())
}

/// Exact header lookup after trimming. Markdown extraction already trims
/// cells; contract names are trimmed here so surrounding spaces never change
/// the match.
fn column_index(header: &[String], name: &str) -> Option<usize> {
    let name = name.trim();
    header.iter().position(|h| h.trim() == name)
}

#[allow(clippy::too_many_arguments)]
fn push(
    diagnostics: &mut Vec<Diagnostic>,
    id: &str,
    document_type: Option<&str>,
    path: &str,
    line: Option<u32>,
    contract_ref: &str,
    message: String,
    expected: Option<String>,
    actual: Option<String>,
) {
    diagnostics.push(Diagnostic {
        id: id.to_string(),
        severity: Severity::Error,
        message,
        document_type: document_type.map(str::to_string),
        path: path.to_string(),
        line,
        column: None,
        contract_ref: Some(contract_ref.to_string()),
        expected,
        actual,
        remediation: Some(
            "Fix the document table or the contract; never relax the check to pass.".to_string(),
        ),
    });
}

/// Lane A: validate every `markdownTables` entry (DOC304).
pub fn check_markdown_tables(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for cfg in &contract.markdown_tables {
        let contract_ref = format!("markdownTables[{}]", cfg.id);
        let selected = match select(cfg, documents) {
            Ok(selected) => selected,
            Err(reason) => {
                push(
                    diagnostics,
                    "DOC304",
                    Some(&cfg.document_type),
                    &anchor_path(cfg, documents),
                    None,
                    &contract_ref,
                    format!("markdown table ({}): {reason}", cfg.id),
                    Some(format!("exactly one table under heading '{}'", cfg.heading)),
                    Some(reason),
                );
                continue;
            }
        };
        check_one_table(cfg, &selected, &contract_ref, diagnostics);
    }
}

fn check_one_table(
    cfg: &MarkdownTable,
    selected: &Selected<'_>,
    contract_ref: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let doc = selected.doc;
    let table = selected.table;
    let dt = doc.document_type.as_deref();
    let header = &table.header;
    let location = |line: u32| format!("{}:{line}", doc.rel);

    // Duplicate header columns make every column-index lookup ambiguous.
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for name in header {
        *counts.entry(name.trim()).or_default() += 1;
    }
    for (name, count) in &counts {
        if *count > 1 {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(table.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: duplicate column '{name}' (x{count})",
                    cfg.id,
                    location(table.line)
                ),
                Some("each column exactly once".to_string()),
                Some(format!("'{name}' x{count}")),
            );
        }
    }

    // Required columns must exist in the header.
    for name in &cfg.required_columns {
        if column_index(header, name).is_none() {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(table.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: missing required column '{}'",
                    cfg.id,
                    location(table.line),
                    name.trim()
                ),
                Some(name.trim().to_string()),
                Some("absent".to_string()),
            );
        }
    }

    // The key column and every constrained column must be real columns.
    if let Some(key) = &cfg.key_column {
        if column_index(header, key).is_none() {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(table.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: key column '{}' is absent",
                    cfg.id,
                    location(table.line),
                    key.trim()
                ),
                Some(key.trim().to_string()),
                Some("absent".to_string()),
            );
        }
    }
    for name in cfg.columns.keys() {
        if column_index(header, name).is_none() {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(table.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: constrained column '{}' is absent",
                    cfg.id,
                    location(table.line),
                    name.trim()
                ),
                Some(name.trim().to_string()),
                Some("absent".to_string()),
            );
        }
    }
    for name in [&cfg.planned_column, &cfg.actual_column]
        .into_iter()
        .flatten()
    {
        if column_index(header, name).is_none() {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(table.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: configured date column '{}' is absent",
                    cfg.id,
                    location(table.line),
                    name.trim()
                ),
                Some(name.trim().to_string()),
                Some("absent".to_string()),
            );
        }
    }

    let key_idx = cfg
        .key_column
        .as_deref()
        .and_then(|k| column_index(header, k));
    let mut seen_keys: BTreeMap<String, u32> = BTreeMap::new();

    for row in &table.rows {
        // Rows longer than the header cannot be addressed column-wise and
        // mean the table is malformed. (pulldown-cmark already pads short
        // rows and truncates long ones per GFM, so this is a guard for
        // extractor changes, not the usual ragged-row case.)
        if row.cells.len() > header.len() {
            push(
                diagnostics,
                "DOC304",
                dt,
                &doc.rel,
                Some(row.line),
                contract_ref,
                format!(
                    "markdown table ({}) at {}: row has {} cells, header has {}",
                    cfg.id,
                    location(row.line),
                    row.cells.len(),
                    header.len()
                ),
                Some(format!("{} cells", header.len())),
                Some(format!("{} cells", row.cells.len())),
            );
            continue;
        }

        // Key uniqueness. An empty key is always an error: it is neither
        // unique-checkable nor comparable, so it must never be skipped just
        // because the key column has no separate constraint entry.
        let mut empty_key = false;
        if let Some(idx) = key_idx {
            let key = row.cells.get(idx).map(|c| c.trim()).unwrap_or("");
            if key.is_empty() {
                empty_key = true;
                push(
                    diagnostics,
                    "DOC304",
                    dt,
                    &doc.rel,
                    Some(row.line),
                    contract_ref,
                    format!(
                        "markdown table ({}) at {}: empty key cell in column '{}'",
                        cfg.id,
                        location(row.line),
                        cfg.key_column.as_deref().unwrap_or("")
                    ),
                    Some("non-empty key".to_string()),
                    Some("empty".to_string()),
                );
            } else {
                if let Some(first) = seen_keys.get(key) {
                    push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: duplicate key '{key}' in column '{}' (first at line {first})",
                            cfg.id,
                            location(row.line),
                            cfg.key_column.as_deref().unwrap_or("")
                        ),
                        Some("unique key".to_string()),
                        Some(key.to_string()),
                    );
                } else {
                    seen_keys.insert(key.to_string(), row.line);
                }
            }
        }

        // Cell constraints: empty first (one diagnostic per cell), then
        // pattern and enum only for non-empty values.
        for (name, constraint) in &cfg.columns {
            let Some(idx) = column_index(header, name) else {
                continue;
            };
            let value = row.cells.get(idx).map(|c| c.trim()).unwrap_or("");
            let is_key = key_idx == Some(idx);
            let is_required_col = cfg.required_columns.iter().any(|c| c.trim() == name.trim());
            let required = constraint.required || is_key || is_required_col;
            if value.is_empty() {
                if required && !(is_key && empty_key) {
                    push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: empty required cell in column '{}'",
                            cfg.id,
                            location(row.line),
                            name.trim()
                        ),
                        Some("non-empty value".to_string()),
                        Some("empty".to_string()),
                    );
                }
                continue;
            }
            if let Some(pattern) = &constraint.pattern {
                match Regex::new(pattern) {
                    Ok(re) if !re.is_match(value) => push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: cell '{value}' in column '{}' does not match pattern '{pattern}'",
                            cfg.id,
                            location(row.line),
                            name.trim()
                        ),
                        Some(pattern.clone()),
                        Some(value.to_string()),
                    ),
                    Ok(_) => {}
                    Err(e) => push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) column '{}': invalid pattern ({e})",
                            cfg.id,
                            name.trim()
                        ),
                        Some("valid regex".to_string()),
                        Some(pattern.clone()),
                    ),
                }
            }
            if let Some(values) = &constraint.allowed_values {
                if !values.iter().any(|v| v == value) {
                    push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: cell '{value}' in column '{}' is not one of [{}]",
                            cfg.id,
                            location(row.line),
                            name.trim(),
                            values.join(", ")
                        ),
                        Some(values.join(", ")),
                        Some(value.to_string()),
                    );
                }
            }
            if let Some(rank) = &constraint.state_rank {
                if rank_of(rank, value).is_none() {
                    push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: state '{value}' in column '{}' is not listed in stateRank [{}]",
                            cfg.id,
                            location(row.line),
                            name.trim(),
                            rank.join(" < ")
                        ),
                        Some(rank.join(", ")),
                        Some(value.to_string()),
                    );
                }
            }
        }

        // A required column with no per-column constraint still enforces a
        // non-empty cell (presence and content are separate requirements,
        // but an empty required column is never useful).
        for name in &cfg.required_columns {
            if cfg.columns.keys().any(|c| c.trim() == name.trim()) {
                continue;
            }
            let Some(idx) = column_index(header, name) else {
                continue;
            };
            let value = row.cells.get(idx).map(|c| c.trim()).unwrap_or("");
            if value.is_empty() && !(key_idx == Some(idx) && empty_key) {
                push(
                    diagnostics,
                    "DOC304",
                    dt,
                    &doc.rel,
                    Some(row.line),
                    contract_ref,
                    format!(
                        "markdown table ({}) at {}: empty required cell in column '{}'",
                        cfg.id,
                        location(row.line),
                        name.trim()
                    ),
                    Some("non-empty value".to_string()),
                    Some("empty".to_string()),
                );
            }
        }
    }

    // Planned-vs-actual dates: only ISO `YYYY-MM-DD` values are comparable.
    // A non-ISO value (or an empty cell) is skipped on purpose: guessing a
    // date from free text would turn an unknown into a false ordering claim.
    if let (Some(planned), Some(actual)) = (&cfg.planned_column, &cfg.actual_column) {
        if let (Some(pidx), Some(aidx)) =
            (column_index(header, planned), column_index(header, actual))
        {
            for row in &table.rows {
                let pv = row.cells.get(pidx).map(|c| c.trim()).unwrap_or("");
                let av = row.cells.get(aidx).map(|c| c.trim()).unwrap_or("");
                let (Some(pd), Some(ad)) = (parse_iso_date(pv), parse_iso_date(av)) else {
                    continue;
                };
                if ad < pd {
                    push(
                        diagnostics,
                        "DOC304",
                        dt,
                        &doc.rel,
                        Some(row.line),
                        contract_ref,
                        format!(
                            "markdown table ({}) at {}: actual date '{}' in column '{}' is before planned date '{}' in column '{}'",
                            cfg.id,
                            location(row.line),
                            av,
                            actual.trim(),
                            pv,
                            planned.trim()
                        ),
                        Some(format!("actual >= planned ({pv})")),
                        Some(av.to_string()),
                    );
                }
            }
        }
    }
}

/// Position of `state` in an ordered rank list (strongest last).
fn rank_of(rank: &[String], state: &str) -> Option<usize> {
    rank.iter().position(|s| s == state)
}

/// Strict ISO calendar date `YYYY-MM-DD`. Anything else is not comparable
/// and is skipped by the planned/actual check rather than guessed.
fn parse_iso_date(value: &str) -> Option<(i32, u32, u32)> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(i, b)| matches!(i, 4 | 7) || b.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

/// Days in a month for a real calendar date, so `2026-02-30` is rejected
/// instead of ordered as if it existed.
fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Resolve a table id to its selected table, silently skipping configuration
/// that Lane A already reported as missing/ambiguous.
fn select_by_id<'a>(
    contract: &Contract,
    id: &str,
    documents: &'a [AnalyzedDocument],
) -> Option<Selected<'a>> {
    let cfg = contract.markdown_tables.iter().find(|t| t.id == id)?;
    select(cfg, documents).ok()
}

/// Lane B: ID definition/reference traceability (DOC305).
pub fn check_id_traceability(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    check_id_traceability_with_budget(
        contract,
        documents,
        diagnostics,
        ids::MAX_TOTAL_EXPANDED_BYTES as u128,
    );
}

/// Same pass with an explicit verification-wide byte budget. The budget is
/// shared by every rule (diagnostics from all rules stay alive in the same
/// vector), so it is created once here and never restored per rule. A
/// parameter instead of a contract field keeps the public contract unchanged;
/// tests use a small value to prove the accumulation without large data.
fn check_id_traceability_with_budget(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
    total_byte_budget: u128,
) {
    let mut total_bytes_budget = total_byte_budget;
    for trace in &contract.id_traceability {
        let contract_ref = format!("idTraceability[{}]", trace.id);
        // Registry: the union of every configured definition source. A
        // source that cannot be selected or lacks its column makes the
        // registry incomplete, which is never treated as a complete (or
        // empty) registry.
        let mut defined: BTreeMap<String, (String, u32, String)> = BTreeMap::new();
        let mut registry_complete = true;
        for source in trace.definitions.as_slice() {
            let Some(def) = select_by_id(contract, &source.table, documents) else {
                registry_complete = false;
                continue;
            };
            let Some(def_idx) = column_index(&def.table.header, &source.column) else {
                registry_complete = false;
                push(
                    diagnostics,
                    "DOC305",
                    def.doc.document_type.as_deref(),
                    &def.doc.rel,
                    Some(def.table.line),
                    &contract_ref,
                    format!(
                        "id traceability ({}): definition column '{}' is absent from table '{}'",
                        trace.id,
                        source.column.trim(),
                        source.table
                    ),
                    Some(source.column.trim().to_string()),
                    Some("absent".to_string()),
                );
                continue;
            };
            for row in &def.table.rows {
                let value = row.cells.get(def_idx).map(|c| c.trim()).unwrap_or("");
                if value.is_empty() {
                    push(
                        diagnostics,
                        "DOC305",
                        def.doc.document_type.as_deref(),
                        &def.doc.rel,
                        Some(row.line),
                        &contract_ref,
                        format!(
                            "id traceability ({}): empty definition in column '{}'",
                            trace.id,
                            source.column.trim()
                        ),
                        Some("defined ID".to_string()),
                        Some("empty".to_string()),
                    );
                    continue;
                }
                if let Some((first_path, first_line, first_where)) = defined.get(value) {
                    push(
                        diagnostics,
                        "DOC305",
                        def.doc.document_type.as_deref(),
                        &def.doc.rel,
                        Some(row.line),
                        &contract_ref,
                        format!(
                            "id traceability ({}): duplicate definition '{value}' at {}:{} (first at {first_path}:{first_line} {first_where})",
                            trace.id, def.doc.rel, row.line
                        ),
                        Some("unique definition".to_string()),
                        Some(value.to_string()),
                    );
                } else {
                    defined.insert(
                        value.to_string(),
                        (
                            def.doc.rel.clone(),
                            row.line,
                            format!("{}.{}", source.table, source.column.trim()),
                        ),
                    );
                }
            }
        }

        let parsing = trace.reference_parsing.as_ref();
        let extract = parsing.is_some_and(|p| p.mode == ReferenceMode::Extract);
        let expand_ranges = parsing.is_some_and(|p| p.expand_ranges);
        let scope = trace.prefix_scope.as_ref();
        let mut expansion_budget = ids::MAX_EXPANDED_IDS_PER_RULE;
        let mut expansion_bytes_budget = ids::MAX_EXPANDED_BYTES_PER_RULE as u128;

        let mut referenced: BTreeSet<String> = BTreeSet::new();
        for reference in &trace.references {
            let Some(sel) = select_by_id(contract, &reference.table, documents) else {
                continue;
            };
            let Some(idx) = column_index(&sel.table.header, &reference.column) else {
                push(
                    diagnostics,
                    "DOC305",
                    sel.doc.document_type.as_deref(),
                    &sel.doc.rel,
                    Some(sel.table.line),
                    &contract_ref,
                    format!(
                        "id traceability ({}): reference column '{}' is absent from table '{}'",
                        trace.id,
                        reference.column.trim(),
                        reference.table
                    ),
                    Some(reference.column.trim().to_string()),
                    Some("absent".to_string()),
                );
                continue;
            };
            for row in &sel.table.rows {
                let value = row.cells.get(idx).map(|c| c.trim()).unwrap_or("");
                if value.is_empty() {
                    continue;
                }
                let parsed = if extract {
                    ids::parse_extract(value, expand_ranges, scope)
                } else {
                    ids::parse_exact(value, expand_ranges, scope)
                };
                for problem in &parsed.problems {
                    push(
                        diagnostics,
                        "DOC305",
                        sel.doc.document_type.as_deref(),
                        &sel.doc.rel,
                        Some(row.line),
                        &contract_ref,
                        format!("id traceability ({}): {}", trace.id, problem.describe()),
                        Some("well-formed ID reference".to_string()),
                        Some(value.to_string()),
                    );
                }
                for item in &parsed.items {
                    match item {
                        RefItem::Literal(literal) => {
                            referenced.insert(literal.clone());
                            if !defined.contains_key(literal) {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): undefined reference '{literal}' (not defined in the configured definition registry)",
                                        trace.id
                                    ),
                                    Some("defined ID".to_string()),
                                    Some(literal.clone()),
                                );
                            }
                        }
                        RefItem::Id(token) => {
                            let id = token.value();
                            match ids::classify_prefix(scope, &token.prefix) {
                                ids::PrefixClass::Included => {
                                    referenced.insert(id.clone());
                                    if !defined.contains_key(&id) {
                                        push(
                                            diagnostics,
                                            "DOC305",
                                            sel.doc.document_type.as_deref(),
                                            &sel.doc.rel,
                                            Some(row.line),
                                            &contract_ref,
                                            format!(
                                                "id traceability ({}): undefined reference '{id}' (not defined in the configured definition registry)",
                                                trace.id
                                            ),
                                            Some("defined ID".to_string()),
                                            Some(id),
                                        );
                                    }
                                }
                                // Explicitly excluded: never validated here and
                                // never reported as verified by this rule.
                                // Explicitly excluded: never validated here and
                                // never counted as a verified correspondence
                                // for requireComplete (DOC-R40). The definition
                                // set itself is not shrunk.
                                ids::PrefixClass::Excluded => {}
                                ids::PrefixClass::Unknown => {
                                    push(
                                        diagnostics,
                                        "DOC305",
                                        sel.doc.document_type.as_deref(),
                                        &sel.doc.rel,
                                        Some(row.line),
                                        &contract_ref,
                                        format!(
                                            "id traceability ({}): unknown prefix '{}' in reference '{id}' (not listed in prefixScope.include/exclude)",
                                            trace.id, token.prefix
                                        ),
                                        Some("declared prefix".to_string()),
                                        Some(token.prefix.clone()),
                                    );
                                }
                            }
                        }
                        RefItem::Range(range) => {
                            let class = ids::classify_prefix(scope, &range.prefix);
                            if class == ids::PrefixClass::Unknown {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): unknown prefix '{}' in ID range (not listed in prefixScope.include/exclude)",
                                        trace.id, range.prefix
                                    ),
                                    Some("declared prefix".to_string()),
                                    Some(range.prefix.clone()),
                                );
                                continue;
                            }
                            // Explicitly excluded: never validated by this
                            // rule and never counted as a verified
                            // correspondence (DOC-R40), so do not expand it.
                            if class == ids::PrefixClass::Excluded {
                                continue;
                            }
                            let Some(planned_bytes) = range.planned_bytes() else {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): ID range size computation overflowed; range is not expanded",
                                        trace.id
                                    ),
                                    Some("representable range size".to_string()),
                                    Some("overflow".to_string()),
                                );
                                continue;
                            };
                            if range.count() > expansion_budget {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): ID range expansion exceeds the cumulative limit of {} IDs for this rule",
                                        trace.id,
                                        ids::MAX_EXPANDED_IDS_PER_RULE
                                    ),
                                    Some("cumulative expansion limit".to_string()),
                                    Some(range.count().to_string()),
                                );
                                continue;
                            }
                            if planned_bytes > expansion_bytes_budget {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): ID range expansion exceeds the cumulative byte limit of {} bytes for this rule",
                                        trace.id,
                                        ids::MAX_EXPANDED_BYTES_PER_RULE
                                    ),
                                    Some("cumulative expansion byte limit".to_string()),
                                    Some(planned_bytes.to_string()),
                                );
                                continue;
                            }
                            // Verification-wide budget: diagnostics from every
                            // rule stay in the shared vector, so the per-rule
                            // budget alone does not bound retention. Never
                            // restored when a rule ends and checked before any
                            // ID is generated.
                            if planned_bytes > total_bytes_budget {
                                push(
                                    diagnostics,
                                    "DOC305",
                                    sel.doc.document_type.as_deref(),
                                    &sel.doc.rel,
                                    Some(row.line),
                                    &contract_ref,
                                    format!(
                                        "id traceability ({}): ID range expansion exceeds the verification-wide byte budget of {} bytes; range is not expanded",
                                        trace.id,
                                        ids::MAX_TOTAL_EXPANDED_BYTES
                                    ),
                                    Some("verification-wide byte budget".to_string()),
                                    Some(planned_bytes.to_string()),
                                );
                                continue;
                            }
                            expansion_budget -= range.count();
                            expansion_bytes_budget -= planned_bytes;
                            total_bytes_budget -= planned_bytes;
                            for id in range.expand() {
                                referenced.insert(id.clone());
                                if !defined.contains_key(&id) {
                                    push(
                                        diagnostics,
                                        "DOC305",
                                        sel.doc.document_type.as_deref(),
                                        &sel.doc.rel,
                                        Some(row.line),
                                        &contract_ref,
                                        format!(
                                            "id traceability ({}): undefined reference '{id}' (expanded from an ID range; not defined in the configured definition registry)",
                                            trace.id
                                        ),
                                        Some("defined ID".to_string()),
                                        Some(id),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if trace.require_complete {
            if registry_complete {
                for (value, (path, line, _)) in &defined {
                    if !referenced.contains(value) {
                        push(
                            diagnostics,
                            "DOC305",
                            None,
                            path,
                            Some(*line),
                            &contract_ref,
                            format!(
                                "id traceability ({}): defined ID '{value}' has no reference",
                                trace.id
                            ),
                            Some("at least one reference".to_string()),
                            Some("none".to_string()),
                        );
                    }
                }
            } else {
                // An incomplete registry cannot prove complete coverage:
                // never let it look like an empty (fully covered) one.
                push(
                    diagnostics,
                    "DOC305",
                    None,
                    ".",
                    None,
                    &contract_ref,
                    format!(
                        "id traceability ({}): definition registry incomplete (a configured table or column could not be verified); requireComplete is not evaluated",
                        trace.id
                    ),
                    Some("complete definition registry".to_string()),
                    Some("incomplete".to_string()),
                );
            }
        }
    }
}

/// Lane C: canonical vs transcription value comparison (DOC302).
pub fn check_table_comparisons(
    contract: &Contract,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for cmp in &contract.table_comparisons {
        check_one_comparison(contract, cmp, documents, diagnostics);
    }
}

fn side_key_column<'a>(
    contract: &'a Contract,
    side: &'a documentation_contract::ComparisonTableRef,
) -> Option<&'a str> {
    side.key_column.as_deref().or_else(|| {
        contract
            .markdown_tables
            .iter()
            .find(|t| t.id == side.table)
            .and_then(|t| t.key_column.as_deref())
    })
}

fn check_one_comparison(
    contract: &Contract,
    cmp: &TableComparison,
    documents: &[AnalyzedDocument],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let contract_ref = format!("tableComparisons[{}]", cmp.id);
    let Some(canon) = select_by_id(contract, &cmp.canonical.table, documents) else {
        return;
    };
    let Some(trans) = select_by_id(contract, &cmp.transcription.table, documents) else {
        return;
    };
    let Some(canon_key) = side_key_column(contract, &cmp.canonical)
        .and_then(|k| column_index(&canon.table.header, k).map(|i| (k, i)))
    else {
        push(
            diagnostics,
            "DOC304",
            canon.doc.document_type.as_deref(),
            &canon.doc.rel,
            Some(canon.table.line),
            &contract_ref,
            format!(
                "table comparison ({}): canonical key column is absent from table '{}'",
                cmp.id, cmp.canonical.table
            ),
            Some("existing key column".to_string()),
            Some("absent".to_string()),
        );
        return;
    };
    let Some(trans_key) = side_key_column(contract, &cmp.transcription)
        .and_then(|k| column_index(&trans.table.header, k).map(|i| (k, i)))
    else {
        push(
            diagnostics,
            "DOC304",
            trans.doc.document_type.as_deref(),
            &trans.doc.rel,
            Some(trans.table.line),
            &contract_ref,
            format!(
                "table comparison ({}): transcription key column is absent from table '{}'",
                cmp.id, cmp.transcription.table
            ),
            Some("existing key column".to_string()),
            Some("absent".to_string()),
        );
        return;
    };

    // Column mapping: canonical column -> transcription column. A mapping
    // that names a column absent from its table is a contract/table error.
    let mut mapping: Vec<(String, usize, String, usize, CompareMode)> = Vec::new();
    for (from, to) in &cmp.columns {
        let Some(from_idx) = column_index(&canon.table.header, from) else {
            push(
                diagnostics,
                "DOC304",
                canon.doc.document_type.as_deref(),
                &canon.doc.rel,
                Some(canon.table.line),
                &contract_ref,
                format!(
                    "table comparison ({}): canonical column '{}' is absent from table '{}'",
                    cmp.id,
                    from.trim(),
                    cmp.canonical.table
                ),
                Some(from.trim().to_string()),
                Some("absent".to_string()),
            );
            continue;
        };
        let Some(to_idx) = column_index(&trans.table.header, to) else {
            push(
                diagnostics,
                "DOC304",
                trans.doc.document_type.as_deref(),
                &trans.doc.rel,
                Some(trans.table.line),
                &contract_ref,
                format!(
                    "table comparison ({}): transcription column '{}' is absent from table '{}'",
                    cmp.id,
                    to.trim(),
                    cmp.transcription.table
                ),
                Some(to.trim().to_string()),
                Some("absent".to_string()),
            );
            continue;
        };
        mapping.push((
            from.trim().to_string(),
            from_idx,
            to.trim().to_string(),
            to_idx,
            cmp.compare.get(from).copied().unwrap_or_default(),
        ));
    }

    let canon_rows = keyed_rows(
        &canon,
        canon_key.1,
        cmp,
        "canonical",
        &contract_ref,
        diagnostics,
    );
    let trans_rows = keyed_rows(
        &trans,
        trans_key.1,
        cmp,
        "transcription",
        &contract_ref,
        diagnostics,
    );

    for (key, (line, cells)) in &canon_rows {
        match trans_rows.get(key) {
            Some((tline, tcells)) => {
                for (from, from_idx, to, to_idx, mode) in &mapping {
                    let cv = cells.get(*from_idx).map(|c| c.trim()).unwrap_or("");
                    let tv = tcells.get(*to_idx).map(|c| c.trim()).unwrap_or("");
                    if cv.is_empty() && tv.is_empty() {
                        if cmp.require_value {
                            push_missing(
                                diagnostics,
                                cmp,
                                &contract_ref,
                                &trans,
                                *tline,
                                key,
                                from,
                                "both sides are empty",
                            );
                        }
                        continue;
                    }
                    if cv.is_empty() || tv.is_empty() {
                        let detail = if cv.is_empty() {
                            format!("canonical column '{from}' is empty")
                        } else {
                            format!("transcription column '{to}' is empty")
                        };
                        push_missing(
                            diagnostics,
                            cmp,
                            &contract_ref,
                            &trans,
                            *tline,
                            key,
                            from,
                            &detail,
                        );
                        continue;
                    }
                    if *mode == CompareMode::AtLeast {
                        compare_at_least(
                            contract,
                            cmp,
                            &contract_ref,
                            &canon,
                            &trans,
                            *tline,
                            key,
                            from,
                            to,
                            cv,
                            tv,
                            diagnostics,
                        );
                        continue;
                    }
                    if cv != tv {
                        push(
                            diagnostics,
                            "DOC302",
                            trans.doc.document_type.as_deref(),
                            &trans.doc.rel,
                            Some(*tline),
                            &contract_ref,
                            format!(
                                "value mismatch ({}) for key '{key}' column '{from}': canonical '{cv}' at {}:{line}, transcription '{tv}'",
                                cmp.id, canon.doc.rel
                            ),
                            Some(format!(
                                "{cv} (canonical {}:{line} column {from})",
                                canon.doc.rel
                            )),
                            Some(tv.to_string()),
                        );
                    }
                }
            }
            None => {
                if cmp.require_value {
                    push_missing(
                        diagnostics,
                        cmp,
                        &contract_ref,
                        &trans,
                        trans.table.line,
                        key,
                        "row",
                        "key has no transcription row",
                    );
                }
            }
        }
    }
    if cmp.require_value {
        for (key, (line, _)) in &trans_rows {
            if !canon_rows.contains_key(key) {
                push(
                    diagnostics,
                    "DOC302",
                    trans.doc.document_type.as_deref(),
                    &trans.doc.rel,
                    Some(*line),
                    &contract_ref,
                    format!(
                        "value mismatch ({}): transcription key '{key}' is not defined in canonical table '{}'",
                        cmp.id, cmp.canonical.table
                    ),
                    Some("key defined in canonical table".to_string()),
                    Some(key.clone()),
                );
            }
        }
    }
}

/// State rank declared for a table column, matched with the same trimming as
/// header lookup.
fn table_state_rank<'a>(
    contract: &'a Contract,
    table_id: &str,
    column: &str,
) -> Option<&'a [String]> {
    contract
        .markdown_tables
        .iter()
        .find(|t| t.id == table_id)?
        .columns
        .iter()
        .find(|(name, _)| name.trim() == column.trim())?
        .1
        .state_rank
        .as_deref()
}

/// `compare: at-least` for one mapped column. The transcription may claim a
/// state equal to or stronger than the canonical one, never weaker. An
/// unranked state is reported, never silently compared: a missing rank must
/// not look like a satisfied claim.
#[allow(clippy::too_many_arguments)]
fn compare_at_least(
    contract: &Contract,
    cmp: &TableComparison,
    contract_ref: &str,
    canon: &Selected<'_>,
    trans: &Selected<'_>,
    line: u32,
    key: &str,
    from: &str,
    to: &str,
    canonical_value: &str,
    transcription_value: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let canonical_rank = table_state_rank(contract, &cmp.canonical.table, from);
    let transcription_rank = table_state_rank(contract, &cmp.transcription.table, to);
    let (Some(canonical_rank), Some(transcription_rank)) = (canonical_rank, transcription_rank)
    else {
        push(
            diagnostics,
            "DOC302",
            trans.doc.document_type.as_deref(),
            &trans.doc.rel,
            Some(line),
            contract_ref,
            format!(
                "value mismatch ({}) for key '{key}' column '{from}': 'at-least' needs stateRank on both sides",
                cmp.id
            ),
            Some("stateRank on canonical and transcription columns".to_string()),
            Some(transcription_value.to_string()),
        );
        return;
    };
    // Ranks are positions. A different vocabulary (even with the same states
    // in another order) would compare unrelated positions and could pass a
    // weaker claim, so it fails closed here as well as at contract load.
    if canonical_rank != transcription_rank {
        push(
            diagnostics,
            "DOC302",
            trans.doc.document_type.as_deref(),
            &trans.doc.rel,
            Some(line),
            contract_ref,
            format!(
                "value mismatch ({}) for key '{key}' column '{from}': rank vocabularies differ (canonical [{}], transcription [{}])",
                cmp.id,
                canonical_rank.join(" < "),
                transcription_rank.join(" < ")
            ),
            Some("identical stateRank on both sides".to_string()),
            Some(transcription_value.to_string()),
        );
        return;
    }
    let (Some(canonical_pos), Some(transcription_pos)) = (
        rank_of(canonical_rank, canonical_value),
        rank_of(transcription_rank, transcription_value),
    ) else {
        push(
            diagnostics,
            "DOC302",
            trans.doc.document_type.as_deref(),
            &trans.doc.rel,
            Some(line),
            contract_ref,
            format!(
                "value mismatch ({}) for key '{key}' column '{from}': cannot compare unranked state (canonical '{canonical_value}', transcription '{transcription_value}')",
                cmp.id
            ),
            Some(format!(
                "states listed in stateRank [{}]",
                canonical_rank.join(" < ")
            )),
            Some(transcription_value.to_string()),
        );
        return;
    };
    if transcription_pos < canonical_pos {
        push(
            diagnostics,
            "DOC302",
            trans.doc.document_type.as_deref(),
            &trans.doc.rel,
            Some(line),
            contract_ref,
            format!(
                "value mismatch ({}) for key '{key}' column '{from}': transcription state '{transcription_value}' (rank {transcription_pos}) is weaker than canonical state '{canonical_value}' (rank {canonical_pos}) at {}:{line}",
                cmp.id, canon.doc.rel
            ),
            Some(format!(
                "at least '{canonical_value}' (canonical {}:{line} column {from})",
                canon.doc.rel
            )),
            Some(transcription_value.to_string()),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_missing(
    diagnostics: &mut Vec<Diagnostic>,
    cmp: &TableComparison,
    contract_ref: &str,
    trans: &Selected<'_>,
    line: u32,
    key: &str,
    column: &str,
    detail: &str,
) {
    push(
        diagnostics,
        "DOC302",
        trans.doc.document_type.as_deref(),
        &trans.doc.rel,
        Some(line),
        contract_ref,
        format!(
            "value mismatch ({}): missing value for key '{key}' column '{column}': {detail}",
            cmp.id
        ),
        Some("value present on both sides".to_string()),
        Some("missing".to_string()),
    );
}

/// Index rows by key column. Duplicate keys are reported and the first row
/// wins (never a silent overwrite).
fn keyed_rows<'a>(
    selected: &Selected<'a>,
    key_idx: usize,
    cmp: &TableComparison,
    side: &str,
    contract_ref: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> BTreeMap<String, (u32, Vec<String>)> {
    let mut map: BTreeMap<String, (u32, Vec<String>)> = BTreeMap::new();
    for row in &selected.table.rows {
        let key = row.cells.get(key_idx).map(|c| c.trim()).unwrap_or("");
        if key.is_empty() {
            push(
                diagnostics,
                "DOC302",
                selected.doc.document_type.as_deref(),
                &selected.doc.rel,
                Some(row.line),
                contract_ref,
                format!("value mismatch ({}): empty {side} key cell", cmp.id),
                Some("non-empty key".to_string()),
                Some("empty".to_string()),
            );
            continue;
        }
        if let Some((first, _)) = map.get(key) {
            push(
                diagnostics,
                "DOC302",
                selected.doc.document_type.as_deref(),
                &selected.doc.rel,
                Some(row.line),
                contract_ref,
                format!(
                    "value mismatch ({}): duplicate {side} key '{key}' (first at line {first})",
                    cmp.id
                ),
                Some("unique key per side".to_string()),
                Some(key.to_string()),
            );
            continue;
        }
        map.insert(key.to_string(), (row.line, row.cells.clone()));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::parse_markdown;
    use std::path::PathBuf;

    fn contract(json: serde_json::Value) -> Contract {
        serde_json::from_value(json).expect("test contract must deserialize")
    }

    fn base(extra: serde_json::Value) -> Contract {
        let mut base = serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [
                { "name": "req", "paths": ["docs/req.md"] },
                { "name": "acceptance", "paths": ["docs/acceptance.md"] }
            ],
        });
        for (k, v) in extra.as_object().expect("object") {
            base[k] = v.clone();
        }
        contract(base)
    }

    fn doc(rel: &str, ty: &str, body: &str) -> AnalyzedDocument {
        AnalyzedDocument {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            document_type: Some(ty.to_string()),
            parsed: parse_markdown(body),
        }
    }

    const REQS_MD: &str = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | Start | IMPLEMENTED |\n| FR-002 | Register | PARTIALLY_IMPLEMENTED |\n";
    const ACC_MD: &str = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001 | IMPLEMENTED |\n";

    fn table_config() -> serde_json::Value {
        serde_json::json!({
            "markdownTables": [
                {
                    "id": "reqs",
                    "documentType": "req",
                    "heading": "Requirement List",
                    "keyColumn": "ID",
                    "requiredColumns": ["ID", "Requirement", "Status"],
                    "columns": {
                        "ID": { "pattern": "^FR-[0-9]{3}$" },
                        "Status": { "enum": ["IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "NOT_IMPLEMENTED"] }
                    }
                },
                {
                    "id": "acc",
                    "documentType": "acceptance",
                    "heading": "Acceptance Table",
                    "keyColumn": "Requirement ID",
                    "columns": {
                        "Requirement ID": { "pattern": "^FR-[0-9]{3}$" },
                        "Status": { "enum": ["IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "NOT_IMPLEMENTED"] }
                    }
                }
            ]
        })
    }

    fn configured(extra: serde_json::Value) -> Contract {
        let mut all = table_config();
        for (k, v) in extra.as_object().expect("object") {
            all[k] = v.clone();
        }
        base(all)
    }

    fn run_a(contract: &Contract, documents: &[AnalyzedDocument]) -> Vec<Diagnostic> {
        let mut diags = Vec::new();
        check_markdown_tables(contract, documents, &mut diags);
        diags
    }

    fn run_b(contract: &Contract, documents: &[AnalyzedDocument]) -> Vec<Diagnostic> {
        let mut diags = Vec::new();
        check_id_traceability(contract, documents, &mut diags);
        diags
    }

    fn run_c(contract: &Contract, documents: &[AnalyzedDocument]) -> Vec<Diagnostic> {
        let mut diags = Vec::new();
        check_table_comparisons(contract, documents, &mut diags);
        diags
    }

    fn ids(diags: &[Diagnostic]) -> Vec<&str> {
        diags.iter().map(|d| d.id.as_str()).collect()
    }

    // ---- Lane A ----

    #[test]
    fn valid_tables_pass() {
        let c = configured(serde_json::json!({}));
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        assert!(run_a(&c, &docs).is_empty(), "{:#?}", run_a(&c, &docs));
    }

    #[test]
    fn missing_table_is_doc304() {
        let c = configured(serde_json::json!({}));
        let docs = [doc("docs/req.md", "req", "# Requirements\n\nno table\n")];
        let diags = run_a(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC304", "DOC304"]);
        assert!(diags[0].message.contains("target table not found"));
        assert_eq!(diags[0].line, None);
    }

    #[test]
    fn ambiguous_table_is_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | a | IMPLEMENTED |\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-002 | b | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags.iter().any(|d| d.message.contains("ambiguous")),
            "{diags:#?}"
        );
    }

    #[test]
    fn missing_required_column_is_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n| FR-001 | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("missing required column 'Requirement'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn duplicate_column_is_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status | Status |\n|---|---|---|---|\n| FR-001 | a | IMPLEMENTED | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate column 'Status'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn duplicate_key_is_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | a | IMPLEMENTED |\n| FR-001 | b | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate key 'FR-001'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn invalid_pattern_and_enum_are_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-1 | a | DONE |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("does not match pattern")),
            "{diags:#?}"
        );
        assert!(
            diags.iter().any(|d| d.message.contains("is not one of")),
            "{diags:#?}"
        );
    }

    #[test]
    fn empty_required_cell_is_doc304() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 |  | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags.iter().any(|d| d
                .message
                .contains("empty required cell in column 'Requirement'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn table_in_code_fence_is_never_selected() {
        let c = configured(serde_json::json!({}));
        let body = "# Requirements\n\n## Requirement List\n\n```md\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | a | IMPLEMENTED |\n```\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("target table not found")),
            "{diags:#?}"
        );
    }

    #[test]
    fn japanese_cells_are_compared_exactly() {
        let c = configured(serde_json::json!({
            "markdownTables": [{
                "id": "reqs", "documentType": "req", "heading": "Requirement List",
                "keyColumn": "ID",
                "columns": { "Status": { "enum": ["実装済み", "一部実装"] } }
            }]
        }));
        let ok = "# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n| FR-001 | 実装済み |\n";
        let docs = [doc("docs/req.md", "req", ok)];
        assert!(run_a(&c, &docs).is_empty());
        let bad = "# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n| FR-001 | 未実装 |\n";
        let docs = [doc("docs/req.md", "req", bad)];
        assert!(run_a(&c, &docs)
            .iter()
            .any(|d| d.message.contains("is not one of")));
    }

    #[test]
    fn no_configured_tables_means_no_diagnostics() {
        let c = base(serde_json::json!({}));
        let docs = [doc("docs/req.md", "req", "# Requirements\n\nanything\n")];
        assert!(run_a(&c, &docs).is_empty());
    }

    #[test]
    fn empty_key_is_reported_without_a_key_column_constraint() {
        // keyColumn alone (no requiredColumns, no columns entry) still makes an
        // empty key cell an error: a blank ID is neither unique-checkable nor
        // comparable and must never be skipped.
        let c = configured(serde_json::json!({
            "markdownTables": [{
                "id": "reqs", "documentType": "req", "heading": "Requirement List",
                "keyColumn": "ID"
            }]
        }));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n|  | IMPLEMENTED |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC304"], "{diags:#?}");
        assert!(diags[0].message.contains("empty key cell"));
    }

    #[test]
    fn multiple_definition_tables_form_one_registry() {
        let c = base(serde_json::json!({
            "markdownTables": [
                { "id": "defs-a", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID" },
                { "id": "defs-b", "documentType": "req", "heading": "Second List", "keyColumn": "ID" },
                { "id": "refs", "documentType": "acceptance", "heading": "Acceptance Table", "keyColumn": "Requirement ID" }
            ],
            "idTraceability": [{
                "id": "trace",
                "definitions": [
                    { "table": "defs-a", "column": "ID" },
                    { "table": "defs-b", "column": "ID" }
                ],
                "references": [{ "table": "refs", "column": "Requirement ID" }]
            }]
        }));
        let req = "# Requirements\n\n## Requirement List\n\n| ID |\n|---|\n| X-001 |\n\n## Second List\n\n| ID |\n|---|\n| X-002 |\n";
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID |\n|---|\n| X-002 |\n";
        let docs = [
            doc("docs/req.md", "req", req),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        assert!(run_b(&c, &docs).is_empty(), "{:#?}", run_b(&c, &docs));
    }

    #[test]
    fn cross_table_duplicate_definition_is_doc305_with_both_locations() {
        let c = base(serde_json::json!({
            "markdownTables": [
                { "id": "defs-a", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID" },
                { "id": "defs-b", "documentType": "req", "heading": "Second List", "keyColumn": "ID" }
            ],
            "idTraceability": [{
                "id": "trace",
                "definitions": [
                    { "table": "defs-a", "column": "ID" },
                    { "table": "defs-b", "column": "ID" }
                ],
                "references": [{ "table": "defs-a", "column": "ID" }]
            }]
        }));
        let req = "# Requirements\n\n## Requirement List\n\n| ID |\n|---|\n| X-001 |\n\n## Second List\n\n| ID |\n|---|\n| X-001 |\n";
        let docs = [doc("docs/req.md", "req", req)];
        let diags = run_b(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC305"], "{diags:#?}");
        assert!(diags[0].message.contains("duplicate definition 'X-001'"));
        assert!(diags[0].message.contains("first at docs/req.md:"));
    }

    #[test]
    fn incomplete_registry_never_looks_complete() {
        let c = base(serde_json::json!({
            "markdownTables": [
                { "id": "defs-a", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID" }
            ],
            "idTraceability": [{
                "id": "trace",
                "definitions": [
                    { "table": "defs-a", "column": "ID" },
                    { "table": "defs-missing", "column": "ID" }
                ],
                "references": [{ "table": "defs-a", "column": "ID" }],
                "requireComplete": true
            }]
        }));
        // defs-missing is not declared, so its table cannot be selected.
        let req = "# Requirements\n\n## Requirement List\n\n| ID |\n|---|\n| X-001 |\n";
        let docs = [doc("docs/req.md", "req", req)];
        let diags = run_b(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("definition registry incomplete")),
            "{diags:#?}"
        );
        assert!(
            !diags.iter().any(|d| d.message.contains("has no reference")),
            "incomplete registry must not be reported as uncovered: {diags:#?}"
        );
    }

    #[test]
    fn document_path_disambiguates_same_heading() {
        let body = "# Doc\n\n## Requirement List\n\n| ID |\n|---|\n| X-001 |\n";
        let docs = [doc("docs/a.md", "req", body), doc("docs/b.md", "req", body)];
        // No document path: the heading matches two tables -> ambiguous.
        let ambiguous = base(serde_json::json!({
            "markdownTables": [{
                "id": "t", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID"
            }]
        }));
        assert!(run_a(&ambiguous, &docs)
            .iter()
            .any(|d| d.message.contains("ambiguous")));
        // Explicit document path narrows to exactly one table.
        let narrowed = base(serde_json::json!({
            "markdownTables": [{
                "id": "t", "documentType": "req", "heading": "Requirement List",
                "document": "docs/b.md", "keyColumn": "ID"
            }]
        }));
        assert!(
            run_a(&narrowed, &docs).is_empty(),
            "{:#?}",
            run_a(&narrowed, &docs)
        );
        // A path that matches no document is an error, never a pass.
        let missing = base(serde_json::json!({
            "markdownTables": [{
                "id": "t", "documentType": "req", "heading": "Requirement List",
                "document": "docs/none.md", "keyColumn": "ID"
            }]
        }));
        assert!(run_a(&missing, &docs)
            .iter()
            .any(|d| d.message.contains("target table not found")));
    }

    // ---- Lane B ----

    fn trace_config(require_complete: bool) -> Contract {
        configured(serde_json::json!({
            "idTraceability": [{
                "id": "req-trace",
                "definitions": { "table": "reqs", "column": "ID" },
                "references": [{ "table": "acc", "column": "Requirement ID" }],
                "requireComplete": require_complete
            }]
        }))
    }

    #[test]
    fn valid_trace_passes() {
        let c = trace_config(true);
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        // FR-002 has no reference, so requireComplete reports exactly one.
        let diags = run_b(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC305"]);
        assert!(diags[0]
            .message
            .contains("defined ID 'FR-002' has no reference"));
    }

    #[test]
    fn undefined_reference_is_doc305() {
        let c = trace_config(false);
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-003 | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        let diags = run_b(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC305"]);
        assert!(diags[0].message.contains("undefined reference 'FR-003'"));
        assert_eq!(diags[0].path, "docs/acceptance.md");
        assert!(diags[0].line.is_some());
    }

    #[test]
    fn duplicate_definition_is_doc305() {
        let c = trace_config(false);
        let req = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | a | IMPLEMENTED |\n| FR-001 | b | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", req),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        let diags = run_b(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate definition 'FR-001'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn range_notation_is_not_expanded_and_fails_closed() {
        // Explicit ID sets are the supported minimum; a range-looking cell is
        // a literal value, so it is an undefined reference unless literally
        // defined. Never silently expanded or ignored.
        let c = trace_config(false);
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001〜002 | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        let diags = run_b(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC305"]);
        assert!(diags[0]
            .message
            .contains("undefined reference 'FR-001〜002'"));
    }

    // ---- Lane B: range/extraction/scope matrix (DOC-F03/F04/F05) ----

    fn trace_with(extra: serde_json::Value, require_complete: bool) -> Contract {
        let mut trace = serde_json::json!({
            "id": "trace",
            "definitions": { "table": "defs", "column": "ID" },
            "references": [{ "table": "refs", "column": "Requirement ID" }],
        });
        if require_complete {
            trace["requireComplete"] = serde_json::json!(true);
        }
        for (k, v) in extra.as_object().expect("object") {
            trace[k] = v.clone();
        }
        base(serde_json::json!({
            "markdownTables": [
                { "id": "defs", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID" },
                { "id": "refs", "documentType": "acceptance", "heading": "Acceptance Table", "keyColumn": "Requirement ID" }
            ],
            "idTraceability": [trace]
        }))
    }

    fn run_trace(
        extra: serde_json::Value,
        require_complete: bool,
        defs: &[&str],
        refs: &[&str],
    ) -> Vec<Diagnostic> {
        let contract = trace_with(extra, require_complete);
        let def_rows: String = defs.iter().map(|d| format!("| {d} |\n")).collect();
        let ref_rows: String = refs.iter().map(|r| format!("| {r} |\n")).collect();
        let documents = [
            doc(
                "docs/req.md",
                "req",
                &format!("# Requirements\n\n## Requirement List\n\n| ID |\n|---|\n{def_rows}"),
            ),
            doc(
                "docs/acceptance.md",
                "acceptance",
                &format!(
                    "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID |\n|---|\n{ref_rows}"
                ),
            ),
        ];
        run_b(&contract, &documents)
    }

    fn ranges() -> serde_json::Value {
        serde_json::json!({ "referenceParsing": { "expandRanges": true } })
    }

    fn extract_ranges() -> serde_json::Value {
        serde_json::json!({ "referenceParsing": { "mode": "extract", "expandRanges": true } })
    }

    fn extract_only() -> serde_json::Value {
        serde_json::json!({ "referenceParsing": { "mode": "extract" } })
    }

    fn scoped() -> serde_json::Value {
        serde_json::json!({ "prefixScope": { "include": ["X"], "exclude": ["Y"] } })
    }

    #[test]
    fn finite_range_grammar_matrix() {
        struct Case {
            cell: &'static str,
            defs: &'static [&'static str],
            ok: bool,
            needle: &'static str,
        }
        let cases = [
            Case {
                cell: "X-001〜X-003",
                defs: &["X-001", "X-002", "X-003"],
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001〜003",
                defs: &["X-001", "X-002", "X-003"],
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001〜X-001",
                defs: &["X-001"],
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-009〜012",
                defs: &["X-009", "X-010", "X-011", "X-012"],
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-003〜001",
                defs: &[],
                ok: false,
                needle: "reversed",
            },
            Case {
                cell: "X-001〜Y-003",
                defs: &[],
                ok: false,
                needle: "prefixes differ",
            },
            Case {
                cell: "X-001〜03",
                defs: &[],
                ok: false,
                needle: "digit widths",
            },
            Case {
                cell: "X-001〜",
                defs: &[],
                ok: false,
                needle: "range end",
            },
            Case {
                cell: "X-001〜ABC",
                defs: &[],
                ok: false,
                needle: "range end",
            },
            Case {
                cell: "X-001〜X-003〜X-005",
                defs: &[],
                ok: false,
                needle: "multiple range separators",
            },
        ];
        for case in cases {
            let diags = run_trace(ranges(), false, case.defs, &[case.cell]);
            if case.ok {
                assert!(diags.is_empty(), "{}: {diags:#?}", case.cell);
            } else {
                assert!(
                    diags.iter().any(|d| d.message.contains(case.needle)),
                    "{}: expected '{}', got {diags:#?}",
                    case.cell,
                    case.needle
                );
            }
        }
    }

    #[test]
    fn range_boundary_1000_allowed_1001_rejected_without_partial_expansion() {
        let defs: Vec<String> = (0..1000).map(|n| format!("X-{n:04}")).collect();
        let defs: Vec<&str> = defs.iter().map(String::as_str).collect();
        let ok = run_trace(ranges(), false, &defs, &["X-0000〜0999"]);
        assert!(ok.is_empty(), "1,000 IDs must be allowed: {ok:#?}");
        let over = run_trace(ranges(), false, &defs, &["X-0000〜1000"]);
        assert!(
            over.iter()
                .any(|d| d.message.contains("exceeding the limit")),
            "1,001 IDs must be rejected: {over:#?}"
        );
        assert!(
            !over
                .iter()
                .any(|d| d.message.contains("undefined reference")),
            "a rejected range must not be partially expanded: {over:#?}"
        );
    }

    #[test]
    fn range_overflow_and_huge_integers_fail_closed() {
        let huge = "9".repeat(40);
        let one = format!("{:0>40}", "1");
        for cell in [format!("X-{one}〜{huge}"), format!("X-{huge}〜{one}")] {
            let diags = run_trace(ranges(), false, &[], &[&cell]);
            assert!(
                diags.iter().any(|d| d.message.contains("overflows")),
                "{cell}: {diags:#?}"
            );
        }
    }

    #[test]
    fn undefined_id_inside_range_is_doc305() {
        let diags = run_trace(ranges(), false, &["X-001", "X-003"], &["X-001〜003"]);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("undefined reference 'X-002'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn require_complete_uses_expanded_references() {
        let diags = run_trace(
            ranges(),
            true,
            &["X-001", "X-002", "X-003"],
            &["X-001〜003"],
        );
        assert!(diags.is_empty(), "{diags:#?}");
    }

    #[test]
    fn range_expansion_is_opt_in_and_range_notation_stays_literal() {
        let diags = run_trace(serde_json::json!({}), false, &["X-001"], &["X-001〜002"]);
        assert_eq!(ids(&diags), vec!["DOC305"], "{diags:#?}");
        assert!(diags[0]
            .message
            .contains("undefined reference 'X-001〜002'"));
    }

    #[test]
    fn multi_id_extraction_matrix() {
        struct Case {
            cell: &'static str,
            defs: &'static [&'static str],
            extra: fn() -> serde_json::Value,
            ok: bool,
            needle: &'static str,
        }
        let cases = [
            Case {
                cell: "X-001, X-003",
                defs: &["X-001", "X-003"],
                extra: extract_only,
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001 / X-003",
                defs: &["X-001", "X-003"],
                extra: extract_only,
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001とX-003を参照",
                defs: &["X-001", "X-003"],
                extra: extract_only,
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001〜003, X-005",
                defs: &["X-001", "X-002", "X-003", "X-005"],
                extra: extract_ranges,
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-001, X-999",
                defs: &["X-001"],
                extra: extract_only,
                ok: false,
                needle: "undefined reference 'X-999'",
            },
            Case {
                cell: "no ids here",
                defs: &[],
                extra: extract_only,
                ok: false,
                needle: "no ID found",
            },
            Case {
                cell: "X-001〜003",
                defs: &[],
                extra: extract_only,
                ok: false,
                needle: "expandRanges is not enabled",
            },
            Case {
                cell: "X-001〜Y-003",
                defs: &[],
                extra: extract_ranges,
                ok: false,
                needle: "prefixes differ",
            },
        ];
        for case in cases {
            let diags = run_trace((case.extra)(), false, case.defs, &[case.cell]);
            if case.ok {
                assert!(diags.is_empty(), "{}: {diags:#?}", case.cell);
            } else {
                assert!(
                    diags.iter().any(|d| d.message.contains(case.needle)),
                    "{}: expected '{}', got {diags:#?}",
                    case.cell,
                    case.needle
                );
            }
        }
    }

    #[test]
    fn malformed_id_is_reported_even_beside_a_valid_one() {
        let mut extra = extract_only();
        extra["prefixScope"] = scoped()["prefixScope"].clone();
        let diags = run_trace(extra, false, &["X-001"], &["X-001, X-ABC"]);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("malformed ID-like reference 'X-ABC'")),
            "a malformed candidate must never be silently dropped: {diags:#?}"
        );
    }

    #[test]
    fn empty_reference_cell_is_skipped() {
        let diags = run_trace(extract_only(), false, &[], &[""]);
        assert!(diags.is_empty(), "{diags:#?}");
    }

    #[test]
    fn prefix_scope_matrix() {
        struct Case {
            cell: &'static str,
            extra: serde_json::Value,
            ok: bool,
            needle: &'static str,
        }
        let mut range_with_scope = extract_ranges();
        range_with_scope["prefixScope"] = scoped()["prefixScope"].clone();
        let cases = [
            Case {
                cell: "X-001",
                extra: scoped(),
                ok: true,
                needle: "",
            },
            Case {
                cell: "X-999",
                extra: scoped(),
                ok: false,
                needle: "undefined reference 'X-999'",
            },
            Case {
                cell: "Y-001",
                extra: scoped(),
                ok: true,
                needle: "",
            },
            Case {
                cell: "Z-001",
                extra: scoped(),
                ok: false,
                needle: "unknown prefix 'Z'",
            },
            Case {
                cell: "X-ABC",
                extra: scoped(),
                ok: false,
                needle: "malformed ID-like reference",
            },
            Case {
                cell: "X-001, X002",
                extra: scoped(),
                ok: false,
                needle: "malformed ID-like reference",
            },
            Case {
                cell: "X002",
                extra: scoped(),
                ok: false,
                needle: "malformed ID-like reference",
            },
            Case {
                cell: "X-001〜Y-003",
                extra: range_with_scope,
                ok: false,
                needle: "prefixes differ",
            },
        ];
        for case in cases {
            let diags = run_trace(case.extra, false, &["X-001"], &[case.cell]);
            if case.ok {
                assert!(diags.is_empty(), "{}: {diags:#?}", case.cell);
            } else {
                assert!(
                    diags.iter().any(|d| d.message.contains(case.needle)),
                    "{}: expected '{}', got {diags:#?}",
                    case.cell,
                    case.needle
                );
            }
        }
    }

    #[test]
    fn prefix_scope_does_not_shrink_require_complete() {
        let diags = run_trace(scoped(), true, &["X-001", "Y-001"], &["Y-001"]);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("defined ID 'X-001' has no reference")),
            "excluded prefixes must stay in the required definition set: {diags:#?}"
        );
        // DOC-R40: an excluded reference is not a verified correspondence, so
        // it does not satisfy requireComplete; the definition itself stays.
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("defined ID 'Y-001' has no reference")),
            "excluded reference must not count as correspondence: {diags:#?}"
        );
    }

    #[test]
    fn excluded_range_reference_does_not_satisfy_require_complete() {
        let mut extra = scoped();
        extra["referenceParsing"] = extract_ranges()["referenceParsing"].clone();
        let diags = run_trace(extra, true, &["X-001", "Y-001", "Y-002"], &["Y-001〜002"]);
        for id in ["Y-001", "Y-002"] {
            assert!(
                diags.iter().any(|d| d
                    .message
                    .contains(&format!("defined ID '{id}' has no reference"))),
                "excluded range IDs must not count ({id}): {diags:#?}"
            );
        }
    }

    #[test]
    fn cross_rule_expansion_bytes_are_not_reset_per_rule() {
        // Two rules each expand 10 IDs of 5 bytes (50 bytes). With a shared
        // 60-byte verification budget the second rule must be rejected; if the
        // budget were re-created per rule both would pass.
        let contract = base(serde_json::json!({
            "markdownTables": [
                { "id": "d1", "documentType": "req", "heading": "Requirement List", "keyColumn": "ID" },
                { "id": "d2", "documentType": "req", "heading": "Second List", "keyColumn": "ID" },
                { "id": "r1", "documentType": "acceptance", "heading": "Acceptance Table", "keyColumn": "Requirement ID" }
            ],
            "idTraceability": [
                {
                    "id": "t1", "definitions": { "table": "d1", "column": "ID" },
                    "references": [{ "table": "r1", "column": "Requirement ID" }],
                    "referenceParsing": { "mode": "extract", "expandRanges": true }
                },
                {
                    "id": "t2", "definitions": { "table": "d2", "column": "ID" },
                    "references": [{ "table": "r1", "column": "Requirement ID" }],
                    "referenceParsing": { "mode": "extract", "expandRanges": true }
                }
            ]
        }));
        let rows: String = (1..=10).map(|n| format!("| X-{n:03} |\n")).collect();
        let documents = [
            doc(
                "docs/req.md",
                "req",
                &format!("# Requirements\n\n## Requirement List\n\n| ID |\n|---|\n{rows}\n## Second List\n\n| ID |\n|---|\n{rows}"),
            ),
            doc(
                "docs/acceptance.md",
                "acceptance",
                "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID |\n|---|\n| X-001〜010 |\n",
            ),
        ];
        let mut diags = Vec::new();
        check_id_traceability_with_budget(&contract, &documents, &mut diags, 60);
        let global: Vec<&Diagnostic> = diags
            .iter()
            .filter(|d| d.message.contains("verification-wide byte budget"))
            .collect();
        assert_eq!(
            global.len(),
            1,
            "exactly the second rule is rejected: {diags:#?}"
        );
        assert!(global[0].message.contains("t2"), "{:#?}", global[0]);
        // A budget that fits both rules (100 bytes) keeps them both working.
        let mut diags = Vec::new();
        check_id_traceability_with_budget(&contract, &documents, &mut diags, 100);
        assert!(diags.is_empty(), "{diags:#?}");
    }

    #[test]
    fn range_byte_budget_rejects_before_expansion() {
        // 1,000 IDs is within every ID cap, but a 20,000-byte prefix makes the
        // generated text exceed the per-rule byte budget. Computing the plan
        // needs no large allocation.
        let prefix = "X".repeat(20_000);
        let cell = format!("{prefix}-0000〜0999");
        let diags = run_trace(extract_ranges(), false, &[], &[cell.as_str()]);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("cumulative byte limit")),
            "{diags:#?}"
        );
    }

    #[test]
    fn cumulative_expansion_cap_is_enforced() {
        let defs: Vec<String> = (0..1000).map(|n| format!("X-{n:04}")).collect();
        let defs: Vec<&str> = defs.iter().map(String::as_str).collect();
        let refs: Vec<&str> = std::iter::repeat_n("X-0000〜0999", 101).collect();
        let diags = run_trace(ranges(), false, &defs, &refs);
        let cap: Vec<&Diagnostic> = diags
            .iter()
            .filter(|d| d.message.contains("cumulative limit"))
            .collect();
        assert_eq!(
            cap.len(),
            1,
            "exactly the 101st range is over the cap: {diags:#?}"
        );
    }

    // ---- Lane C ----

    fn comparison_config(require_value: bool) -> Contract {
        configured(serde_json::json!({
            "tableComparisons": [{
                "id": "req-status",
                "canonical": { "table": "reqs", "keyColumn": "ID" },
                "transcription": { "table": "acc", "keyColumn": "Requirement ID" },
                "columns": { "Status": "Status" },
                "requireValue": require_value
            }]
        }))
    }

    #[test]
    fn matching_values_pass() {
        let c = comparison_config(false);
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        assert!(run_c(&c, &docs).is_empty(), "{:#?}", run_c(&c, &docs));
    }

    #[test]
    fn mismatch_reports_both_locations_and_values() {
        let c = comparison_config(false);
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001 | NOT_IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        let diags = run_c(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC302"]);
        let d = &diags[0];
        assert_eq!(d.path, "docs/acceptance.md");
        assert!(d.line.is_some());
        assert!(d
            .message
            .contains("value mismatch (req-status) for key 'FR-001'"));
        assert!(d.message.contains("canonical 'IMPLEMENTED'"));
        assert!(d.message.contains("transcription 'NOT_IMPLEMENTED'"));
        assert!(d.expected.as_deref().unwrap().contains("docs/req.md"));
        assert_eq!(d.actual.as_deref(), Some("NOT_IMPLEMENTED"));
        assert_eq!(
            d.contract_ref.as_deref(),
            Some("tableComparisons[req-status]")
        );
    }

    #[test]
    fn duplicate_canonical_key_is_doc302() {
        let c = comparison_config(false);
        let req = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n| FR-001 | a | IMPLEMENTED |\n| FR-001 | b | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", req),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        let diags = run_c(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("duplicate canonical key 'FR-001'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn missing_transcription_reported_only_when_required() {
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        // FR-002 has no transcription row: silent by default (a referencing
        // document is not forced to transcribe), reported with requireValue.
        assert!(run_c(&comparison_config(false), &docs).is_empty());
        let diags = run_c(&comparison_config(true), &docs);
        assert!(
            diags.iter().any(|d| d.message.contains("key 'FR-002'")
                && d.message.contains("no transcription row")),
            "{diags:#?}"
        );
    }

    #[test]
    fn transcription_only_key_reported_only_when_required() {
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001 | IMPLEMENTED |\n| FR-999 | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        assert!(run_c(&comparison_config(false), &docs).is_empty());
        let diags = run_c(&comparison_config(true), &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("transcription key 'FR-999'")),
            "{diags:#?}"
        );
    }

    #[test]
    fn empty_value_is_missing_not_a_mismatch() {
        let c = comparison_config(false);
        let acc = "# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001 |  |\n";
        let docs = [
            doc("docs/req.md", "req", REQS_MD),
            doc("docs/acceptance.md", "acceptance", acc),
        ];
        let diags = run_c(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC302"]);
        assert!(diags[0].message.contains("missing value"));
        assert!(!diags[0]
            .message
            .contains("canonical 'IMPLEMENTED', transcription"));
    }

    #[test]
    fn empty_canonical_key_is_reported_in_comparison() {
        let c = comparison_config(false);
        let req = "# Requirements\n\n## Requirement List\n\n| ID | Requirement | Status |\n|---|---|---|\n|  | a | IMPLEMENTED |\n";
        let docs = [
            doc("docs/req.md", "req", req),
            doc("docs/acceptance.md", "acceptance", ACC_MD),
        ];
        let diags = run_c(&c, &docs);
        assert!(
            diags
                .iter()
                .any(|d| d.id == "DOC302" && d.message.contains("empty canonical key cell")),
            "{diags:#?}"
        );
    }

    #[test]
    fn non_target_document_type_is_ignored() {
        let c = configured(serde_json::json!({}));
        // A table under the same heading in an unconfigured document type
        // must not be selected or diagnosed.
        let docs = [doc("docs/other.md", "other", REQS_MD)];
        let diags = run_a(&c, &docs);
        assert!(
            diags.iter().all(|d| d.path != "docs/other.md"),
            "{diags:#?}"
        );
    }

    // ---- Ordered state semantics (stateRank / compare: at-least) ----

    const STATES: [&str; 3] = ["DRAFT", "READ_COMPLETE", "VERIFIED"];

    fn state_config() -> Contract {
        base(serde_json::json!({
            "markdownTables": [
                {
                    "id": "canon", "documentType": "req", "heading": "Requirement List",
                    "keyColumn": "ID",
                    "columns": { "Status": { "stateRank": STATES } }
                },
                {
                    "id": "trans", "documentType": "acceptance", "heading": "Acceptance Table",
                    "keyColumn": "Requirement ID",
                    "columns": { "Status": { "stateRank": STATES } }
                }
            ],
            "tableComparisons": [{
                "id": "state",
                "canonical": { "table": "canon" },
                "transcription": { "table": "trans" },
                "columns": { "Status": "Status" },
                "compare": { "Status": "at-least" },
                "requireValue": true
            }]
        }))
    }

    fn state_docs(canonical: &str, transcription: &str) -> [AnalyzedDocument; 2] {
        [
            doc(
                "docs/req.md",
                "req",
                &format!("# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n| FR-001 | {canonical} |\n"),
            ),
            doc(
                "docs/acceptance.md",
                "acceptance",
                &format!("# Acceptance\n\n## Acceptance Table\n\n| Requirement ID | Status |\n|---|---|\n| FR-001 | {transcription} |\n"),
            ),
        ]
    }

    #[test]
    fn at_least_rejects_a_weaker_transcription_state() {
        // RED half: canonical is stronger than the transcription. Without the
        // rank comparison this is only an inequality, so the specific
        // "weaker" diagnostic proves the ordered check ran.
        let docs = state_docs("VERIFIED", "READ_COMPLETE");
        let diags = run_c(&state_config(), &docs);
        assert_eq!(ids(&diags), vec!["DOC302"], "{diags:#?}");
        assert!(diags[0].message.contains("is weaker than canonical"));
    }

    #[test]
    fn at_least_accepts_equal_and_stronger_transcription_states() {
        // GREEN half: exact comparison would reject the stronger state, so a
        // pass here is only possible when the rank ordering is honoured.
        for (canonical, transcription) in [("READ_COMPLETE", "VERIFIED"), ("VERIFIED", "VERIFIED")]
        {
            let docs = state_docs(canonical, transcription);
            let diags = run_c(&state_config(), &docs);
            assert!(
                diags.is_empty(),
                "{canonical} -> {transcription} must pass: {diags:#?}"
            );
        }
    }

    #[test]
    fn at_least_reports_an_unranked_state_instead_of_comparing_it() {
        let docs = state_docs("VERIFIED", "UNKNOWN");
        let diags = run_c(&state_config(), &docs);
        assert_eq!(ids(&diags), vec!["DOC302"], "{diags:#?}");
        assert!(diags[0].message.contains("cannot compare unranked state"));
    }

    #[test]
    fn state_rank_rejects_an_unlisted_state_as_doc304() {
        let c = configured(serde_json::json!({
            "markdownTables": [{
                "id": "reqs", "documentType": "req", "heading": "Requirement List",
                "keyColumn": "ID",
                "columns": { "Status": { "stateRank": STATES } }
            }]
        }));
        let body = "# Requirements\n\n## Requirement List\n\n| ID | Status |\n|---|---|\n| FR-001 | UNKNOWN |\n";
        let docs = [doc("docs/req.md", "req", body)];
        let diags = run_a(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC304"], "{diags:#?}");
        assert!(diags[0].message.contains("is not listed in stateRank"));
    }

    // ---- Planned vs actual dates ----

    fn date_config(planned: &str, actual: &str) -> Contract {
        base(serde_json::json!({
            "markdownTables": [{
                "id": "dates", "documentType": "req", "heading": "Milestones",
                "keyColumn": "Milestone",
                "plannedColumn": planned,
                "actualColumn": actual
            }]
        }))
    }

    fn date_doc(planned: &str, actual: &str) -> AnalyzedDocument {
        doc(
            "docs/req.md",
            "req",
            &format!("# Requirements\n\n## Milestones\n\n| Milestone | Planned | Actual |\n|---|---|---|\n| v0.1.0 | {planned} | {actual} |\n"),
        )
    }

    #[test]
    fn actual_before_planned_is_doc304() {
        let docs = [date_doc("2026-12-21", "2026-12-20")];
        let diags = run_a(&date_config("Planned", "Actual"), &docs);
        assert_eq!(ids(&diags), vec!["DOC304"], "{diags:#?}");
        assert!(diags[0].message.contains("is before planned date"));
    }

    #[test]
    fn actual_on_or_after_planned_passes() {
        for actual in ["2026-12-21", "2026-12-22"] {
            let docs = [date_doc("2026-12-21", actual)];
            assert!(
                run_a(&date_config("Planned", "Actual"), &docs).is_empty(),
                "{actual}"
            );
        }
    }

    #[test]
    fn non_iso_dates_are_skipped_not_guessed() {
        // An explicit reason, not a silent guess: only ISO dates are ordered.
        for (planned, actual) in [
            ("TBD", "2026-12-20"),
            ("2026-12-21", "soon"),
            ("2026/12/21", "2026-12-20"),
            ("", "2026-12-20"),
        ] {
            let docs = [date_doc(planned, actual)];
            assert!(
                run_a(&date_config("Planned", "Actual"), &docs).is_empty(),
                "'{planned}' vs '{actual}' must be skipped"
            );
        }
        assert!(parse_iso_date("2026-02-30").is_none());
        assert!(parse_iso_date("2026-02-29").is_none());
        assert!(parse_iso_date("2024-02-29").is_some());
        assert!(parse_iso_date("2026-13-01").is_none());
        assert!(parse_iso_date("2026-04-31").is_none());
    }

    #[test]
    fn at_least_never_passes_two_different_rank_vocabularies() {
        // Contract validation rejects this at load, but a programmatically
        // built contract can still reach the check. Ranks are positions:
        // canonical A=0, transcription B=0 would otherwise be an equal rank
        // and a false pass.
        let c = base(serde_json::json!({
            "markdownTables": [
                {
                    "id": "canon", "documentType": "req", "heading": "Requirement List",
                    "keyColumn": "ID",
                    "columns": { "Status": { "stateRank": ["A", "B"] } }
                },
                {
                    "id": "trans", "documentType": "acceptance", "heading": "Acceptance Table",
                    "keyColumn": "Requirement ID",
                    "columns": { "Status": { "stateRank": ["B", "A"] } }
                }
            ],
            "tableComparisons": [{
                "id": "state",
                "canonical": { "table": "canon" },
                "transcription": { "table": "trans" },
                "columns": { "Status": "Status" },
                "compare": { "Status": "at-least" }
            }]
        }));
        let docs = state_docs("A", "B");
        let diags = run_c(&c, &docs);
        assert_eq!(ids(&diags), vec!["DOC302"], "{diags:#?}");
        assert!(diags[0].message.contains("rank vocabularies differ"));
    }
}
