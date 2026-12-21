---
id: 0012
status: proposed
date: 2026-12-21
---

# 0012 Ordered State Semantics and Planned/Actual Dates

## Context

Issue #21 (OpenDumper feedback) lists cross-document consistency classes where a
document claims a *state* that another document contradicts or that a release
artifact has outgrown: a verification state that is weaker than the one claimed
elsewhere (CR-90), stale state text (CR-96), a publication-approval-pending
statement left in a distributed document (CR-113), and planned dates presented
as if they were actual dates (CR-114/117). The existing DOC302 table
comparison can only require *equality*: it treats `READ_COMPLETE` and
`VERIFIED` as unrelated strings, so a weaker state satisfies a stronger claim,
and it has no way to say that a state is stronger than another.

**Label collision.** Merged PR #20 already uses the labels `DOC-F01..F07` for
seven ID-traceability features (ADR 0011). Issue #21 independently uses
`DOC-F01..F07` for the state-consistency classes above. The two sets are
unrelated. This ADR therefore refers to Issue #21 classes by their OpenDumper
CR numbers and never reuses `DOC-F01..F07` as an implementation identifier.

A second constraint is the project's rule that no project-specific vocabulary
is hard-coded. `READ_COMPLETE`, `VERIFIED`, `未実装`, `未検証`, `予定` and
`実績` are domain words; the analyzer must not know them.

## Decision

Two OPTIONAL extensions on the existing Markdown-table machinery; no new rule
ID and `schemaVersion` stays `1`.

1. `markdownTables[].columns.<name>.stateRank` is an ordered list of state
   names for that column, weakest first and strongest last. A non-empty cell
   outside the list is DOC304 (the column's state vocabulary is closed). When
   `enum` is also configured, every enum state must be ranked. Ranks must be
   unique and non-empty.
2. `tableComparisons[].compare` maps a canonical column name to `exact`
   (default) or `at-least`. `at-least` requires the transcription state's rank
   to be greater than or equal to the canonical state's rank: a weaker state
   can never satisfy a stronger claim, while an equal or stronger one can.
   An unranked state is a DOC302, never a silent pass. `at-least` is only
   valid when both the canonical and the transcription column declare
   `stateRank`, and both lists must be identical (same states, same order):
   ranks are positions, so two different vocabularies could compare unrelated
   positions and produce a false pass. A `compare` entry for an unmapped
   column is a load error.
3. `markdownTables[].plannedColumn` and `actualColumn` are an optional ISO
   date (`YYYY-MM-DD`) pair. When both cells parse as real calendar dates, the
   actual date must not precede the planned date (DOC304). Both columns must be
   declared together and must differ. Non-ISO, impossible (`2026-02-30`) or
   empty values are skipped deliberately: guessing a date from free text would
   turn an unknown into a false ordering claim.
4. The new fields are protected by the existing DOC202 exact-equality policy
   (`flag_removed_or_changed`). No inclusion solver is added.

### Issue #21 class mapping

| #21 class | OpenDumper CR | Mechanism | Status |
|---|---|---|---|
| F01 cross-document state contradiction | CR-90 | `stateRank` + `compare: at-least` (DOC302); fixture `cr90` | new semantics on an existing rule |
| F02 verification-state classification | CR-90/100 | `stateRank` closed vocabulary (DOC304) + ordered comparison | new semantics |
| F03 unimplemented vs unverified | CR-100 | distinct states compared with `exact` (DOC302); fixture `cr100` | contract recipe; the analyzer does not decide which label is *true* |
| F04 stale state text | CR-96 | `valueAssertions` against a structured source (DOC302); fixture `cr96` | existing mechanism |
| F05 release/publication state consistency | CR-113 | `stateRank` + `compare: at-least` on publication state (DOC302); fixture `cr113` | new semantics on an existing rule |
| F06 planned vs actual date | CR-114/117 | `plannedColumn`/`actualColumn` (DOC304); fixture `cr114` | new |
| F07 duplicate same fact | CR-99 | structured duplicates already covered by DOC008/DOC305/DOC302 | FOLLOW_UP: prose duplication is not deterministic; belongs to #9 |

CR-116 (a stale release-preparation heading) is **NOT_DETERMINISTIC** with the
current model: a heading is only checked through `requiredSections`,
`allowedSections` or `sectionOrder`, and "this heading is stale because a
release document elsewhere is final" needs cross-document state inference that
a deterministic analyzer cannot make. It is recorded as a FOLLOW_UP rather
than faked with a passing fixture.

### Fixture provenance

The trial contract under `tests/fixtures/issue21/` keeps the analyzer free of
project vocabulary. The document corpus itself lives in `cases.json` (a
non-Markdown data file) and is materialized into a temporary tree by
`crates/documentation-analyzer/tests/issue21.rs`, so fixture documents do not
consume the DOC401 added-document budget. Cases the evidence report marks CONFIRMED with a fixing
commit use REAL OpenDumper excerpts (read-only `git show`; repository
`https://github.com/mao2009/OpenDumper`, base `8da5d39`) with an inline
provenance comment per excerpt; others stay synthetic or documented.

| CR | Evidence status | Fixture | Provenance |
|---|---|---|---|
| CR-90 | CONFIRMED, fixed `0fa16cb` (PR #44) | `real/cr90` (real) + `cr90` (synthetic table) | `CHANGELOG.md` at `0fa16cb^` / `0fa16cb` |
| CR-96 | CONFIRMED, fixed `0fa16cb` (PR #44) | `real/cr96` (real) | `docs/research/poc-results.md` at `0fa16cb^` / `0fa16cb` |
| CR-99 | NOT_REPRODUCED as an ID | none | prose duplication is not deterministic (#9) |
| CR-100 | NOT_REPRODUCED as an ID | `cr100` (synthetic) | no fixing commit; the analyzer detects a label mismatch only |
| CR-113 | CONFIRMED, fixed `e186416`/`6c8b972` (PR #48) | `real/cr113` (real) | `CHANGELOG.md`, `README.md`, `docs/release-notes-v0.1.0.md`, `docs/mvp.md` |
| CR-114/117 | NOT_REPRODUCED as IDs | `cr114` (synthetic) | the date ambiguity is CONFIRMED but no fixing commit or ID exists |
| CR-116 | NOT_REPRODUCED as an ID | none | stale heading needs cross-document state inference |

The real excerpts are detected by configured rules, not by semantic
understanding: `valueAssertions` for CR-90/CR-96 and a trial
`bannedPlaceholders` list for the publication-pending wording in CR-113. If a
real excerpt cannot be detected deterministically it stays documented rather
than being forced into a passing rule.

## Alternatives

- **A dedicated `stateConsistency` rule family.** Rejected: it duplicates the
  table selection, key joining and document scoping already implemented by
  `markdownTables`/`tableComparisons`, and would need a new rule ID for a
  failure DOC302 already describes.
- **Hard-coding the OpenDumper vocabulary.** Rejected: it would make the
  analyzer specific to one project and would encode a judgment about which
  state is stronger that only the project's contract can make.
- **Natural-language contradiction detection.** Rejected: the tool is
  deterministic and LLM-free; the acceptance criteria of Issue #21 explicitly
  do not require full natural-language understanding.
- **Comparing dates against "today".** Rejected: it makes analysis
  non-deterministic over time. Only the planned/actual ordering inside one row
  is checked.

## Consequences

- A contract can rank its own states once and reuse the rank in every
  comparison; the analyzer never learns the vocabulary.
- `exact` stays the default, so every existing contract behaves identically
  (all new fields are absent and default off).
- A weaker claim is an error; a stronger claim is accepted, which is the
  direction that avoids blocking a document that has made more progress than
  its canonical source.
- Unknown states fail closed instead of being ordered arbitrarily.
- Non-ISO dates remain unchecked by design; the skip is documented and tested
  (`non_iso_dates_are_skipped_not_guessed`) rather than silently guessed.
- Prose duplicate detection and stale-heading detection stay out of scope and
  are tracked as FOLLOW_UP items.
