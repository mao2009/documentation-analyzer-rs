---
id: 0011
status: proposed
date: 2026-12-17
---

# 0011 Multi-Table ID Registry and Document-Scoped Selection

## Context

Real-project use (feedback on #2/#10) showed that ID registries are rarely one
table: business IDs live in five tables, open questions in eight, and the same
heading (`## Requirements`) appears in several documents. The single-table
`idTraceability.definitions` and heading-only selection therefore could not be
applied without producing false undefined references or ambiguous selections.

## Decision

Backward-compatible, OPTIONAL extensions; `schemaVersion` stays `1`.

1. `idTraceability.definitions` keeps the original object form and also
   accepts a non-empty array of `{table, column}` sources (DOC-F01). The
   registry is the union of all sources. An empty array or a repeated
   `table/column` pair is a load error. Each source must resolve to exactly one
   table and contain its column; otherwise the registry is *incomplete* and
   `requireComplete` is not evaluated (a DOC305 records the incompleteness).
   Never does an incomplete registry look like a complete or empty one.
2. Duplicate IDs are detected across the whole union, not only per table
   (DOC-F02), and the diagnostic names both locations. The registry scope is
   exactly the configured definition set; unrelated registries are separate
   `idTraceability` entries.
3. `markdownTables[].document` optionally narrows selection to one literal,
   repository-relative path (DOC-F06). It reuses the already-read document set:
   no new file access, no symlink following, no glob. Absent means the previous
   heading-only behaviour. Selection failure stays DOC304.
4. The new fields are protected by the existing DOC202 exact-equality policy
   (`flag_removed_or_changed`): removal or any edit of a trusted rule flags,
   additions stay silent. No regex/glob inclusion solver is added (DOC-F07).

## Alternatives

- One `idTraceability` per definition table: rejected. It makes references to
  IDs defined in another table look undefined, and each entry has its own
  misleading completeness notion.
- A heterogeneous-ID registry with automatic prefix routing: rejected as an
  over-generalized type system; the configured definition set is the scope.
- Document selection by glob or by content hash: deferred. A literal path is
  the smallest form that removes the observed ambiguity without a new matching
  language.
- Expanding ID ranges inside the registry: deferred to a separate finite
  grammar (DOC-F03) so no natural-language guess is introduced.

## Not decided here

Range expansion, multi-ID extraction from one cell, and prefix scoping
(DOC-F03/F04/F05) are a separate cohesive design and are not implemented by
this ADR. Until then, a range-looking cell remains a literal ID and fails
closed unless literally defined.

## Consequences

- Old contracts load and behave exactly as before; existing tests are kept.
- A registry split across tables is one check with one completeness notion.
- Ambiguity from repeated headings is resolvable without new parsing paths.
- Unsupported reference syntax is still reported rather than silently
  expanded.
