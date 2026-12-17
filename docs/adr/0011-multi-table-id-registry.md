---
id: 0011
status: proposed
date: 2026-12-17
---

# 0011 Multi-Table ID Registry, Reference Parsing and Prefix Scope

## Context

Real-project use (feedback on #2/#10) showed that ID registries are rarely one
table: business IDs live in five tables, open questions in eight, and the same
heading (`## Requirements`) appears in several documents. The single-table
`idTraceability.definitions` and heading-only selection therefore could not be
applied without producing false undefined references or ambiguous selections.

A second gap was reference syntax. A cell such as `X-001〜003, X-005` is
ordinary in real traceability tables, but treating it as one literal ID makes
every such row fail, while expanding it naively risks accepting a partially
valid range. Prefixes also need an explicit scope: inferring scope from the
definition registry would hide unknown prefixes instead of diagnosing them.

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
4. `idTraceability.referenceParsing` is opt-in (DOC-F03/F04):
   `mode` is `exact` (default) or `extract`, and `expandRanges` is `false` by
   default. Absent means the original exact-cell behaviour.
5. The reference grammar is fixed, not a DSL:
   an ID is `<prefix>-<digits>` with prefix `[A-Za-z][A-Za-z0-9_]*`; the digit
   width (including leading zeros) is significant. A range is
   `<ID>〜<ID>` (full form) or `<ID>〜<digits>` (abbreviated end prefix), with
   `〜` (U+301C) as the only separator and both ends inclusive. Full form
   requires equal prefixes; both forms require equal digit widths. Reverse
   ranges, missing/non-numeric ends, prefix mismatch, width mismatch and more
   than one separator are rejected. No project prefix is hard-coded.
6. One range expands to at most 1,000 IDs (1,000 allowed, 1,001 rejected).
   The count is computed with checked integer arithmetic before generation, so
   huge integers are rejected rather than wrapped, and a rejected range is
   never partially expanded. A cumulative cap of 100,000 expanded IDs per
   `idTraceability` rule is added: a document is capped at 2 MiB but a range
   encodes 1,000 IDs in a few bytes, so the existing input limits cannot bound
   total expansion work. 100,000 IDs is 100 full ranges and stays a few
   megabytes of strings. Exceeding it is a DOC305, not a warning.
7. Extraction scans only maximal runs of ID characters; spaces, commas,
   slashes, Japanese particles and other punctuation are boundaries. A token
   is a candidate when it is ID-shaped, starts with a declared prefix, or has a
   digit after `-`; malformed candidates are reported, never silently dropped
   next to a valid ID. Range syntax is recognised before single IDs so an end
   ID is never mistaken for an independent reference. A non-empty cell that
   produces no reference at all is a DOC305; an empty cell stays skipped.
8. `idTraceability.prefixScope` optionally declares `include` and `exclude`
   prefix lists (DOC-F05). When present, every reference prefix must be in one
   of them: `include` is registry-checked, `exclude` is not validated by this
   rule (and is not reported as verified), anything else is an unknown-prefix
   DOC305. `include` must be non-empty; a prefix in both lists, a duplicate or
   an invalid prefix is a load error. Scope never removes definitions from the
   `requireComplete` required set and is never inferred from the registry.
9. The new fields are protected by the existing DOC202 exact-equality policy
   (`flag_removed_or_changed`): removal or any edit of a trusted rule flags,
   additions stay silent. No regex/glob inclusion solver is added (DOC-F07).

## Resource limits and correspondence

- ID count caps stay 1,000 per range and 100,000 per traceability rule. In
  addition, the bytes the expansion would generate are computed before
  expanding with checked arithmetic, `(prefix + 1 + width) * count`, and a
  fixed per-rule budget of 16 MiB is enforced. Counts alone cannot bound the
  text: 1,000 IDs can carry a 20,000-byte prefix. 16 MiB leaves every plausible
  registry untouched (100,000 IDs at ~160 bytes still fit) while making the
  worst case finite and independent of the input size. It is an internal
  constant, not a contract setting. The per-rule budget bounds one rule's
  generated text, but NOT retention: the expansion set is released when a rule
  ends while the diagnostics it produced stay in one shared vector (an
  undefined expanded ID is kept in both `message` and `actual`). A further
  fixed verification-wide budget of 64 MiB (4x the per-rule cap) is therefore
  shared by all rules, created once and never restored. It is checked with the
  same checked arithmetic before any ID is generated; exceeding it is a DOC305
  and the range is not expanded. 64 MiB keeps every registry that fits in four
  full rules working, while bounding cross-rule amplification to roughly
  128 MiB of retained expanded-ID text in the worst case. This bounds range
  expansion text only -- not total process memory (base documents, contract and
  output buffers are outside it).
- An excluded prefix is never validated by the rule and never counts as a
  verified correspondence for `requireComplete`; the definition set is not
  shrunk, so the ID is still reported when it has no verified reference.

## Alternatives

- One `idTraceability` per definition table: rejected. It makes references to
  IDs defined in another table look undefined, and each entry has its own
  misleading completeness notion.
- A heterogeneous-ID registry with automatic prefix routing: rejected as an
  over-generalized type system; the configured definition set is the scope.
- Document selection by glob or by content hash: deferred. A literal path is
  the smallest form that removes the observed ambiguity without a new matching
  language.
- A configurable ID grammar or regex DSL: rejected. The structural grammar
  above covers the observed IDs without a second language to validate.
- Inferring prefix scope from the definition registry: rejected. It would
  silently ignore unknown prefixes, which is exactly the failure the explicit
  scope exists to surface.
- Treating the excluded prefix as verified elsewhere: rejected. This rule makes
  no claim about another registry.

## Trust boundary

The contract is trusted input only through the existing base-revision
verification: a candidate contract is compared with the trusted one and any
change to these settings is DOC202. Cell contents are untrusted document data;
the parser is total (bounded work, checked arithmetic) and never panics on
them. No network, LLM or natural-language understanding is involved.

## Consequences

- Old contracts load and behave exactly as before; existing tests are kept.
- A registry split across tables is one check with one completeness notion.
- Ambiguity from repeated headings is resolvable without new parsing paths.
- Range and multi-ID syntax is either expanded completely and checked against
  the registry, or reported; never partially accepted.
- Unsupported reference syntax is still reported rather than silently
  expanded.
