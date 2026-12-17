---
id: 0010
status: proposed
date: 2026-12-16
---

# 0010 Markdown Tables as Structured Data

## Context

Real-project feedback (akinai-rs, issue #10 / #2 comments) showed the gap
between "the four analyzers pass locally" and "the documents are semantically
consistent". Requirements are managed Docs-as-Code in Markdown tables, so a
requirement ID can be defined in one table, referenced in an acceptance table,
and its status repeated in a third place. The existing contract can only check
prose claims against JSON/YAML sources (`valueAssertions`, ADR 0006); forcing a
second JSON/YAML copy of every table would create the double bookkeeping the
project is trying to remove.

Three concrete failure classes were observed:

1. a table cell (status, ID) violates its own declared shape or allowed values;
2. an ID is referenced but never defined (or defined twice), and a declared
   coverage range silently misses an entry;
3. the canonical table says one status while a transcription says another.

This ADR addresses only the mechanical, deterministic part. Natural-language
contradiction, the truth of an implementation status, and the validity of a
security claim remain out of scope.

## Decision

Add three OPTIONAL top-level contract arrays. `schemaVersion` stays `1`; absent
or empty means the feature is off and existing contracts behave exactly as
before. All three share one extraction foundation: GFM tables parsed by
pulldown-cmark into `ParsedMarkdown::tables` (heading context, header, rows,
1-based lines). No new Markdown engine and no regex-based structure parsing.

### Table selection

Every entry addresses a table by `documentType` plus the enclosing section
`heading` (whitespace-normalized, case-insensitive). Exactly one table must
match: zero matches and multiple matches are both reported (DOC304), never a
silent pass. A table inside a fenced code block is never extracted, so it can
never be selected by accident.

### 1. `markdownTables` (Lane A, DOC304)

```json
"markdownTables": [{
  "id": "requirements",
  "documentType": "requirements",
  "heading": "Requirement List",
  "keyColumn": "ID",
  "requiredColumns": ["ID", "Requirement", "Status"],
  "columns": {
    "ID": { "pattern": "^FR-[0-9]{3}$" },
    "Status": { "enum": ["IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "NOT_IMPLEMENTED"] }
  }
}]
```

Checks: target existence/ambiguity, duplicate header columns, required/key/
constrained column presence, empty required cells, key uniqueness, `pattern`
(Rust regex, searched not implicitly anchored), and `enum` (exact match).
Prefixes, status vocabularies, file names and business rules live only in the
contract, never in the analyzer.

### 2. `idTraceability` (Lane B, DOC305)

```json
"idTraceability": [{
  "id": "requirement-trace",
  "definitions": { "table": "requirements", "column": "ID" },
  "references": [{ "table": "acceptance", "column": "Requirement ID" }],
  "requireComplete": true
}]
```

The definition column is the registry. Empty and duplicate definitions are
errors; every reference value must be registered; with `requireComplete` every
defined ID must be referenced at least once (opt-in: projects are not forced to
maintain a full matrix). ID range notation (`NFR-015〜030`) is NOT expanded:
range-looking cells are literal values and therefore fail closed unless
literally defined. Expanding ranges needs an explicit finite grammar (prefix,
digits, separators, expansion cap), which is deliberately deferred until a real
need beyond explicit ID sets is demonstrated.

### 3. `tableComparisons` (Lane C, DOC302)

```json
"tableComparisons": [{
  "id": "requirement-status",
  "canonical": { "table": "requirements", "keyColumn": "ID" },
  "transcription": { "table": "acceptance", "keyColumn": "Requirement ID" },
  "columns": { "Status": "Status" },
  "requireValue": false
}]
```

Only explicitly mapped columns are compared, per key; full-row equality is
never required. Duplicate keys on either side are reported (first row wins, no
silent overwrite). With `requireValue: false` (default) only keys present on
both sides are compared, so a document that merely references the canonical
table is not forced to transcribe values. `requireValue: true` additionally
reports a canonical key with no transcription row and a transcription key
absent from the canonical table. Empty versus empty is a missing value, not a
mismatch. A new diagnostic ID was not introduced: DOC302 already owns
"document value differs from its structured source", and the canonical table is
that source.

### Guarantee scope and documented limits

- Cell values are trimmed and compared byte-exactly; no case folding,
  normalization, or semantic interpretation.
- pulldown-cmark normalizes ragged GFM rows (short rows are padded with empty
  cells, extra cells are dropped). Row-width mismatch is therefore diagnosed
  through the empty-required-cell rule, not by re-parsing raw lines.
- Heading selection uses the parsed section title; `sectionAliases` are not
  applied to table headings.
- YAML front matter, HTML comments, and code blocks never contribute tables.
- The trust boundary is unchanged: table checks run on already-read,
  size-capped, symlink-refused documents; a configured but unreadable target
  fails through the existing DOC006 path, never as a pass.

## Alternatives

- **Require JSON/YAML canonical copies**: rejected: double bookkeeping is the
  problem being solved.
- **Write a Markdown-table engine**: rejected: pulldown-cmark already parses
  GFM tables; a second parser would drift.
- **Build a requirements-management platform / rich contract DSL**: rejected:
  out of scope and an over-generalization; the three arrays above are the
  smallest shape covering the observed failures.
- **Reuse DOC302 for table schema errors**: rejected in part: value mismatch is
  DOC302, but structural/schema problems are a different responsibility, so
  DOC304/DOC305 are new; DOC302 is reused only for the actual value comparison.
- **Expand ID ranges from natural language**: rejected: unbounded and
  guess-prone. Explicit ID sets are the supported minimum.

## Consequences

- Backward compatible; feature-off contracts are untouched.
- Lanes A/B/C share one extractor and one selection function, so they cannot
  disagree about what a table is.
- Unsupported forms (range expansion, alias-aware headings, semantic
  comparison) are documented instead of silently ignored.
- New diagnostics DOC304/DOC305 are added to `explain` and the README table.
