//! Reference-cell parsing for ID traceability (ADR 0011, DOC-F03/F04/F05).
//!
//! One deterministic, regex-free grammar is shared by single IDs, ranges and
//! extraction:
//!
//! - an **ID** is `<prefix>-<digits>`, where `<prefix>` is
//!   `[A-Za-z][A-Za-z0-9_]*` and the numeric part keeps its digit width
//!   (leading zeros are significant);
//! - a **range** is `<ID>〜<ID>` (full form) or `<ID>〜<digits>` (abbreviated
//!   end prefix), both ends inclusive, separator `〜` (U+301C) only.
//!
//! No natural-language understanding is involved. Extraction only recognises
//! tokens in the ID character set; everything else in the cell is ordinary
//! prose. A token is a *candidate* when it is ID-shaped, when it starts with a
//! declared prefix, or when the part after `-` contains a digit. Candidates
//! are never silently dropped: they either parse or become a reported problem.

use documentation_contract::PrefixScope;

/// The only accepted range separator (Owner-approved grammar).
pub const RANGE_SEPARATOR: char = '\u{301C}';

/// Maximum IDs produced by one range (Owner-approved limit).
pub const MAX_RANGE_IDS: u128 = 1_000;

/// Cumulative expansion cap per `idTraceability` rule.
///
/// A document is capped at 2 MiB but a range is a few bytes per 1,000 IDs, so
/// the existing input limit cannot bound total expansion work. 100,000 IDs is
/// 100 full ranges and stays a few megabytes of strings while comfortably
/// covering real traceability tables. See ADR 0011.
pub const MAX_EXPANDED_IDS_PER_RULE: u128 = 100_000;

/// Cumulative bytes of generated ID strings allowed per traceability rule
/// (DOC-R39). The ID-count caps alone do not bound the generated text: a
/// range keeps its source prefix and digit width, so 1,000 IDs with a very
/// long prefix can be tens of megabytes. 16 MiB leaves every plausible real
/// registry untouched (100,000 IDs x ~160 bytes still fits) while making the
/// worst case finite and independent of the input document size. Fixed
/// internal policy, not a contract setting.
pub const MAX_EXPANDED_BYTES_PER_RULE: usize = 16 * 1024 * 1024;

/// Verification-wide cap on expanded ID text across ALL traceability rules
/// (DOC-R41). Per-rule expansion sets are released, but the diagnostics they
/// produce stay in one shared vector, so the per-rule budget alone does not
/// bound retention. This is 4x the per-rule cap, so no registry that fits in
/// four full rules is restricted, while cross-rule amplification is bounded.
/// It limits range-expansion text, not the process's total memory (base
/// documents, the contract and output buffers are outside it).
pub const MAX_TOTAL_EXPANDED_BYTES: usize = 64 * 1024 * 1024;

/// How a reference prefix is treated under the configured scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixClass {
    /// No scope configured, or the prefix is listed in `include`.
    Included,
    /// Explicitly listed in `exclude`.
    Excluded,
    /// Scope configured but the prefix is in neither list.
    Unknown,
}

/// Classify a reference prefix. No scope means every prefix is included;
/// the definition registry is never used to infer scope.
pub fn classify_prefix(scope: Option<&PrefixScope>, prefix: &str) -> PrefixClass {
    match scope {
        None => PrefixClass::Included,
        Some(s) if s.include.iter().any(|p| p == prefix) => PrefixClass::Included,
        Some(s) if s.exclude.iter().any(|p| p == prefix) => PrefixClass::Excluded,
        Some(_) => PrefixClass::Unknown,
    }
}

/// One parsed `<prefix>-<digits>` ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdToken {
    pub prefix: String,
    pub number: String,
}

impl IdToken {
    /// Reassemble the canonical spelling (unchanged from the source token).
    pub fn value(&self) -> String {
        format!("{}-{}", self.prefix, self.number)
    }

    /// Numeric value, or `None` on overflow (never a wrapped value).
    pub fn numeric(&self) -> Option<u128> {
        self.number.parse().ok()
    }

    /// Digit width, including leading zeros.
    pub fn width(&self) -> usize {
        self.number.len()
    }
}

/// Parse a full ID token. Returns `None` for anything that is not exactly
/// `<prefix>-<digits>`.
pub fn parse_id_token(raw: &str) -> Option<IdToken> {
    let (prefix, number) = raw.split_once('-')?;
    if !documentation_contract::is_valid_id_prefix(prefix) {
        return None;
    }
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(IdToken {
        prefix: prefix.to_string(),
        number: number.to_string(),
    })
}

/// Why a range-looking segment was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeProblem {
    /// More than one `〜` in one segment.
    MultipleSeparators,
    /// The start is not a full ID.
    MalformedStart,
    /// The end is neither a full ID nor a digit run.
    MalformedEnd,
    /// Full form with different prefixes.
    PrefixMismatch,
    /// Different digit widths (never silently re-padded).
    WidthMismatch,
    /// End is numerically before start.
    Reverse,
    /// A numeric part does not fit in `u128`.
    Overflow,
    /// More than [`MAX_RANGE_IDS`] IDs.
    TooLarge(u128),
}

impl RangeProblem {
    pub fn describe(self) -> String {
        match self {
            RangeProblem::MultipleSeparators => {
                "multiple range separators (exactly one '〜' is allowed)".to_string()
            }
            RangeProblem::MalformedStart => "range start is not a full ID".to_string(),
            RangeProblem::MalformedEnd => {
                "range end is neither a full ID nor a digit run".to_string()
            }
            RangeProblem::PrefixMismatch => {
                "range prefixes differ (the end prefix must match the start)".to_string()
            }
            RangeProblem::WidthMismatch => {
                "range numeric parts have different digit widths".to_string()
            }
            RangeProblem::Reverse => "range is reversed (end is before start)".to_string(),
            RangeProblem::Overflow => {
                "range numeric part overflows the supported integer".to_string()
            }
            RangeProblem::TooLarge(count) => {
                format!("range expands to {count} IDs, exceeding the limit of {MAX_RANGE_IDS}")
            }
        }
    }
}

/// A validated finite range. `count` is computed once, before generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeRef {
    pub prefix: String,
    pub width: usize,
    pub start: u128,
    pub count: u128,
}

impl RangeRef {
    pub fn count(&self) -> u128 {
        self.count
    }

    /// Bytes that [`RangeRef::expand`] would generate, or `None` on
    /// arithmetic overflow. Every generated ID is
    /// `prefix + "-" + zero-padded number`, so the cost is
    /// `(prefix length + 1 + width) * count`; all steps are checked so an
    /// absurd width or count is rejected instead of wrapping.
    pub fn planned_bytes(&self) -> Option<u128> {
        let per_id = (self.prefix.len() as u128)
            .checked_add(1)?
            .checked_add(self.width as u128)?;
        per_id.checked_mul(self.count)
    }

    /// Expand in ascending order, zero-padded to the source digit width.
    pub fn expand(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.count).map(move |offset| {
            format!(
                "{}-{:0width$}",
                self.prefix,
                self.start + offset,
                width = self.width
            )
        })
    }
}

/// Parse one range segment. The separator must be present.
pub fn parse_range(raw: &str) -> Result<RangeRef, RangeProblem> {
    let mut parts = raw.splitn(3, RANGE_SEPARATOR);
    let left = parts.next().unwrap_or("");
    let right = parts.next().ok_or(RangeProblem::MalformedStart)?;
    if parts.next().is_some() {
        return Err(RangeProblem::MultipleSeparators);
    }
    let start = parse_id_token(left).ok_or(RangeProblem::MalformedStart)?;
    let start_number = start.numeric().ok_or(RangeProblem::Overflow)?;
    let (end_prefix, end_number, width) = if let Some(end) = parse_id_token(right) {
        if end.prefix != start.prefix {
            return Err(RangeProblem::PrefixMismatch);
        }
        if end.width() != start.width() {
            return Err(RangeProblem::WidthMismatch);
        }
        let width = end.width();
        (end.prefix, end.number, width)
    } else if !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit()) {
        if right.len() != start.width() {
            return Err(RangeProblem::WidthMismatch);
        }
        (start.prefix.clone(), right.to_string(), right.len())
    } else {
        return Err(RangeProblem::MalformedEnd);
    };
    let end_number: u128 = end_number.parse().map_err(|_| RangeProblem::Overflow)?;
    if end_number < start_number {
        return Err(RangeProblem::Reverse);
    }
    let count = (end_number - start_number)
        .checked_add(1)
        .ok_or(RangeProblem::TooLarge(u128::MAX))?;
    if count > MAX_RANGE_IDS {
        return Err(RangeProblem::TooLarge(count));
    }
    Ok(RangeRef {
        prefix: end_prefix,
        width,
        start: start_number,
        count,
    })
}

/// Classification of one non-range token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Single {
    Id(IdToken),
    /// ID-like but not valid: reported, never dropped.
    Malformed(String),
    /// Ordinary prose: not an ID candidate.
    Ignored,
}

/// Classify a single token. Candidate detection is deliberately narrow so
/// arbitrary prose is not treated as a broken ID.
pub fn classify_single(raw: &str, scope: Option<&PrefixScope>) -> Single {
    if let Some(token) = parse_id_token(raw) {
        return Single::Id(token);
    }
    let Some((prefix, tail)) = split_candidate(raw) else {
        // A declared prefix immediately followed by a digit (`X002` when `X`
        // is declared) is a clear ID typo, not prose: report it instead of
        // dropping it. Ordinary words starting with the prefix (`Xray`) stay
        // prose, and the longest declared prefix wins when they overlap.
        if let Some(scope) = scope {
            if let Some(p) = scope
                .include
                .iter()
                .chain(scope.exclude.iter())
                .filter(|p| raw.starts_with(p.as_str()))
                .max_by_key(|p| p.len())
            {
                if raw[p.len()..].starts_with(|c: char| c.is_ascii_digit()) {
                    return Single::Malformed(raw.to_string());
                }
            }
        }
        return Single::Ignored;
    };
    let declared = scope.is_some_and(|s| {
        s.include
            .iter()
            .chain(s.exclude.iter())
            .any(|p| p == prefix)
    });
    let tail_has_digit = tail.bytes().any(|b| b.is_ascii_digit());
    if declared || tail_has_digit {
        Single::Malformed(raw.to_string())
    } else {
        Single::Ignored
    }
}

/// Split `prefix-rest` when the token starts like an ID prefix followed by
/// `-`. Returns the leading prefix and the part after the dash.
fn split_candidate(raw: &str) -> Option<(&str, &str)> {
    let end = raw
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(raw.len());
    let prefix = &raw[..end];
    if !documentation_contract::is_valid_id_prefix(prefix) {
        return None;
    }
    raw[end..].strip_prefix('-').map(|tail| (prefix, tail))
}

/// One recognised reference item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefItem {
    Id(IdToken),
    Range(RangeRef),
    /// Not ID-shaped; kept verbatim for the original exact-match registry check.
    Literal(String),
}

/// A reported reference-cell problem. Never silently discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellProblem {
    Malformed(String),
    InvalidRange { raw: String, reason: RangeProblem },
    RangeNotEnabled(String),
    NoId(String),
}

impl CellProblem {
    pub fn describe(&self) -> String {
        match self {
            CellProblem::Malformed(raw) => {
                format!("malformed ID-like reference '{raw}'")
            }
            CellProblem::InvalidRange { raw, reason } => {
                format!("invalid ID range '{raw}': {}", reason.describe())
            }
            CellProblem::RangeNotEnabled(raw) => {
                format!("ID range '{raw}' found but referenceParsing.expandRanges is not enabled")
            }
            CellProblem::NoId(raw) => {
                format!("no ID found in non-empty reference cell '{raw}'")
            }
        }
    }
}

/// Parse result for one reference cell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedCell {
    pub items: Vec<RefItem>,
    pub problems: Vec<CellProblem>,
}

impl ParsedCell {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty() && self.problems.is_empty()
    }
}

/// Exact mode: the whole trimmed cell is one reference expression. Without
/// any new setting this is the original literal-cell behaviour.
pub fn parse_exact(cell: &str, expand_ranges: bool, scope: Option<&PrefixScope>) -> ParsedCell {
    let cell = cell.trim();
    let mut out = ParsedCell::default();
    if expand_ranges && cell.contains(RANGE_SEPARATOR) {
        match parse_range(cell) {
            Ok(range) => out.items.push(RefItem::Range(range)),
            Err(reason) => out.problems.push(CellProblem::InvalidRange {
                raw: cell.to_string(),
                reason,
            }),
        }
        return out;
    }
    if !expand_ranges && scope.is_none() {
        // Backward compatibility: old contracts keep the literal value.
        out.items.push(RefItem::Literal(cell.to_string()));
        return out;
    }
    match classify_single(cell, scope) {
        Single::Id(token) => out.items.push(RefItem::Id(token)),
        Single::Malformed(raw) => out.problems.push(CellProblem::Malformed(raw)),
        Single::Ignored => out.items.push(RefItem::Literal(cell.to_string())),
    }
    out
}

/// Extract mode: scan the cell for reference expressions. Range syntax is
/// recognised before single IDs so an end ID is never mistaken for one.
pub fn parse_extract(cell: &str, expand_ranges: bool, scope: Option<&PrefixScope>) -> ParsedCell {
    let mut out = ParsedCell::default();
    for segment in segments(cell) {
        if segment.contains(RANGE_SEPARATOR) {
            if !expand_ranges {
                out.problems
                    .push(CellProblem::RangeNotEnabled(segment.to_string()));
                continue;
            }
            match parse_range(segment) {
                Ok(range) => out.items.push(RefItem::Range(range)),
                Err(reason) => out.problems.push(CellProblem::InvalidRange {
                    raw: segment.to_string(),
                    reason,
                }),
            }
            continue;
        }
        match classify_single(segment, scope) {
            Single::Id(token) => out.items.push(RefItem::Id(token)),
            Single::Malformed(raw) => out.problems.push(CellProblem::Malformed(raw)),
            Single::Ignored => {}
        }
    }
    if out.is_empty() && !cell.trim().is_empty() {
        out.problems
            .push(CellProblem::NoId(cell.trim().to_string()));
    }
    out
}

/// Maximal runs of ID characters. Everything else (spaces, commas, slashes,
/// Japanese particles) is a boundary, so prose cannot merge two IDs. Tilde
/// look-alikes (`~`, `～`) stay inside the run on purpose: they are not range
/// separators, and splitting there would silently keep the start ID. They are
/// reported as a malformed reference instead.
fn segments(cell: &str) -> impl Iterator<Item = &str> {
    cell.split(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | RANGE_SEPARATOR | '~' | '\u{FF5E}'))
    })
    .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use documentation_contract::PrefixScope;

    fn scope(include: &[&str], exclude: &[&str]) -> PrefixScope {
        PrefixScope {
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn id_token_requires_prefix_and_digits() {
        assert!(parse_id_token("X-001").is_some());
        assert!(parse_id_token("X-ABC").is_none());
        assert!(parse_id_token("1X-001").is_none());
        assert!(parse_id_token("X-").is_none());
        assert!(parse_id_token("X-001-002").is_none());
    }

    #[test]
    fn range_forms_and_widths() {
        let full = parse_range("X-001〜X-003").unwrap();
        assert_eq!(full.count(), 3);
        assert_eq!(
            full.expand().collect::<Vec<_>>(),
            vec!["X-001", "X-002", "X-003"]
        );
        let short = parse_range("X-001〜003").unwrap();
        assert_eq!(short.count(), 3);
        assert_eq!(short, full);
        let one = parse_range("X-001〜X-001").unwrap();
        assert_eq!(one.count(), 1);
        let crossing = parse_range("X-009〜012").unwrap();
        assert_eq!(
            crossing.expand().collect::<Vec<_>>(),
            vec!["X-009", "X-010", "X-011", "X-012"]
        );
    }

    #[test]
    fn range_rejects_invalid_forms() {
        assert_eq!(
            parse_range("X-003〜001").unwrap_err(),
            RangeProblem::Reverse
        );
        assert_eq!(
            parse_range("X-001〜Y-003").unwrap_err(),
            RangeProblem::PrefixMismatch
        );
        assert_eq!(
            parse_range("X-001〜03").unwrap_err(),
            RangeProblem::WidthMismatch
        );
        assert_eq!(
            parse_range("X-001〜").unwrap_err(),
            RangeProblem::MalformedEnd
        );
        assert_eq!(
            parse_range("X-001〜ABC").unwrap_err(),
            RangeProblem::MalformedEnd
        );
        assert_eq!(
            parse_range("X-001〜X-003〜X-005").unwrap_err(),
            RangeProblem::MultipleSeparators
        );
        assert_eq!(
            parse_range("001〜X-005").unwrap_err(),
            RangeProblem::MalformedStart
        );
    }

    #[test]
    fn range_limit_is_inclusive_at_1000() {
        assert_eq!(parse_range("X-0000〜0999").unwrap().count(), 1000);
        assert_eq!(
            parse_range("X-0000〜1000").unwrap_err(),
            RangeProblem::TooLarge(1001)
        );
    }

    #[test]
    fn range_overflow_is_rejected_not_wrapped() {
        let huge = "9".repeat(40);
        let one = format!("{:0>40}", "1");
        assert_eq!(
            parse_range(&format!("X-{one}〜{huge}")).unwrap_err(),
            RangeProblem::Overflow
        );
        assert_eq!(
            parse_range(&format!("X-{huge}〜{one}")).unwrap_err(),
            RangeProblem::Overflow
        );
    }

    #[test]
    fn extraction_keeps_ranges_whole() {
        let parsed = parse_extract("X-001〜003, X-005", true, None);
        assert!(parsed.problems.is_empty(), "{parsed:?}");
        let ids: Vec<String> = parsed
            .items
            .iter()
            .flat_map(|item| match item {
                RefItem::Id(t) => vec![t.value()],
                RefItem::Range(r) => r.expand().collect(),
                RefItem::Literal(s) => vec![s.clone()],
            })
            .collect();
        assert_eq!(ids, vec!["X-001", "X-002", "X-003", "X-005"]);
    }

    #[test]
    fn extraction_reports_malformed_beside_valid() {
        let parsed = parse_extract("X-001, X-ABC", true, Some(&scope(&["X"], &[])));
        assert!(parsed.items.iter().any(|i| matches!(i, RefItem::Id(_))));
        assert!(parsed
            .problems
            .iter()
            .any(|p| matches!(p, CellProblem::Malformed(raw) if raw == "X-ABC")));
    }

    #[test]
    fn prose_without_ids_is_not_a_candidate_but_is_reported() {
        let parsed = parse_extract("see the notes", true, None);
        assert!(parsed.items.is_empty());
        assert!(matches!(parsed.problems.as_slice(), [CellProblem::NoId(_)]));
    }

    #[test]
    fn japanese_particles_are_boundaries() {
        let parsed = parse_extract("X-001とX-003を参照", true, None);
        assert!(parsed.problems.is_empty(), "{parsed:?}");
        assert_eq!(parsed.items.len(), 2);
    }

    #[test]
    fn wrong_tilde_is_reported_not_silently_split() {
        for cell in ["X-001~003", "X-001～003"] {
            let parsed = parse_extract(cell, true, None);
            assert!(
                parsed
                    .problems
                    .iter()
                    .any(|p| matches!(p, CellProblem::Malformed(raw) if raw == cell)),
                "{cell}: {parsed:?}"
            );
            assert!(
                parsed.items.is_empty(),
                "the start ID must not be kept alone: {parsed:?}"
            );
        }
    }

    #[test]
    fn planned_bytes_rejects_overflow() {
        let sane = RangeRef {
            prefix: "X".to_string(),
            width: 3,
            start: 1,
            count: 1000,
        };
        assert_eq!(sane.planned_bytes(), Some(5 * 1000));
        let huge = RangeRef {
            prefix: "X".to_string(),
            width: usize::MAX,
            start: 0,
            count: u128::MAX,
        };
        assert_eq!(huge.planned_bytes(), None);
    }
}
