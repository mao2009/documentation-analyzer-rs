---
id: 0008
status: proposed
date: 2026-12-16
---

# 0008 DOC401 Scope: Excluded vs Unclassified vs Document

## Context

GitHub issue #15: DOC401 ("document exceeds 2 MiB size guard") fired for
files that are not documents. Discovery collapsed "matched a documentType's
paths but was excluded" and "matched nothing" into a single `None`, and the
analysis loop applied a metadata-only size guard to every `None` entry.
Excluded paths therefore produced DOC401 (and DOC010), and a multi-megabyte
binary that no documentType claims was reported as an oversized document.
For included files, the size pre-check also ran before the NUL probe, so an
oversized binary inside a classified tree was DOC401 instead of the
not-text DOC006.

## Decision

Classification is tri-state: `Document(name)`, `Excluded`, or
`Unclassified`, evaluated with the existing first-match-wins paths+exclude
semantics. Excluded entries stay visible to discovery but are never opened,
diagnosed, or analyzed. The unclassified size guard applies only when the
path looks like a document (Markdown under `docs/` or a README). For
included files, at most `BINARY_PROBE_BYTES` (8 KiB) is read first: a NUL
byte yields the existing not-text DOC006 path, otherwise an over-guard file
is DOC401. `MAX_DOCUMENT_BYTES` and the capped read are unchanged.

## Alternatives

Adding per-directory exclusions or relaxing the contract was rejected:
issue #15 is about classification, not about the size cap, and hard-coded
directory exclusions duplicate what the contract already expresses.
Dropping the unclassified guard entirely was rejected because an
unclassified oversized Markdown file under `docs/` is still a stray
document and must stay DOC401.

## Consequences

Excluded files produce no diagnostics, oversized unclaimed binaries are
silent, and an oversized included binary is DOC006 rather than DOC401 when
its first 8 KiB contain a NUL. A NUL after the 8 KiB probe is not scanned
(bounded read by design), so such a file can still be DOC401. The guard is
not weakened: unclassified document-looking files and classified text
documents over the limit still report DOC401 without a full read.
