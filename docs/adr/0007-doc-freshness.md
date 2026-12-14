---
id: 0007
status: proposed
date: 2026-12-14
---

# 0007 Documentation Freshness

## Context

Two rot classes escape the current contract. First, image references:
`check_traceability` iterates `doc.parsed.links`, but the markdown pass only
records `Tag::Link` destinations, never `Tag::Image`, and it ignores raw HTML
entirely, so a deleted or moved image is invisible to DOC009. Second, orphan
documents: guides that no entry point links to anymore are undiscoverable, and
nothing reports them. Issue #10 scopes both (Phase 4/5), alongside the value
consistency of ADR 0006. "Freshness" here means reachability and existence,
not recency: age or last-reviewed arithmetic is a separate problem and is
deferred, not decided, by this ADR.

## Decision

New optional top-level `freshness` object. Absent means everything is off, and
each sub-check is independently opt-in with default off, so existing contracts
are unaffected (`schemaVersion` stays `1`).

```json
"freshness": {
  "checkImages": true,
  "orphanDocuments": { "enabled": true, "entryPoints": ["README.md", "AGENTS.md"] }
}
```

Exact field contract Lane C must implement:

| Field | Type | Required | Default | Rule |
|-------|------|----------|---------|------|
| `checkImages` | boolean | no | `false` | When true, local image references must resolve to existing in-repo files. |
| `orphanDocuments.enabled` | boolean | no | `false` | When true, unreachable classified documents are reported. |
| `orphanDocuments.entryPoints` | string[] | no | `["README.md"]` | Repo-relative paths. Reachability roots; never flagged themselves. Non-empty when the check is enabled (load error otherwise). |

### Image existence

When `checkImages` is true, Lane D extends the markdown pass to record
pulldown-cmark `Tag::Image` destinations with the same code exclusion the
link pass already has (fenced blocks never contribute). Each image target
then resolves with DOC009 semantics unchanged: lexical `.`/`..`
normalization, escaping the root is an error, symlink-aware regular-file
existence check, query/fragment stripping, remote URLs never fetched.
Violations reuse DOC009 at Error severity with image-specific wording
(`broken image reference '...'`, `expected: existing file`); no new ID is
needed, but Lane D confirms the wording so authors can tell images from
links. Raw HTML `<img src>` stays out of MVP scope: the parser ignores HTML
events today, and teaching it HTML attribute parsing is unproven work for
this round. Alt-text quality checks are out of scope entirely.

### Orphan-document detection

When `orphanDocuments.enabled` is true, Lane D builds a directed graph over
classified documents (a document with a resolved `documentType`, honoring
`exclude`): edges are resolved local doc-to-doc links using the same
resolution as DOC009 (anchors and queries stripped, external URLs ignored,
escape attempts are DOC009 errors, not edges). Any classified document not
reachable from any entry point is reported under the new diagnostic DOC303,
severity Error (it only fires when explicitly enabled, so no existing
repository breaks).

DOC303 field mapping: `path` is the orphan document, no line,
`document_type` is its type, `expected` is `reachable from entryPoints [...]`
(actual entry points listed), `actual` is `unlinked`,
`contract_ref` is `freshness.orphanDocuments`, remediation suggests linking
the document from an entry-point-reachable page or adding a root to
`entryPoints`. Sort order follows ADR 0003 (absent line sorts as 0).

False-positive guards, all normative:

- Entry points themselves are never flagged, and reachability is transitive.
- `exclude`d paths are not graph nodes.
- `historical: true` types (ADR 0006) are exempt: archive records are
  legitimately unlinked, and forcing links into them would rewrite history.
- Teams enable the check only after a linking pass; the recommended rollout
  is images first, orphans second, since orphan violations usually require
  prose edits, not path fixes.
- No per-documentType orphan opt-out exists in MVP; the `historical` flag is
  the escape hatch (deferred item below).

Trusted-contract interplay: enabling either check can only add diagnostics,
so it is never a relaxation. Disabling a previously enabled check, adding
entry points (more roots, fewer orphans), or newly exempting content is a
relaxation and must surface as DOC202. Removing entry points tightens the
check and stays silent; swaps (add + remove) flag. (Lane C adds the field
coverage.)

## Alternatives

- **Warnings instead of errors**: rejected. Fail-closed analysis is the
  standing philosophy (ADR 0003); the opt-in gate already protects existing
  repositories, so a weaker severity buys nothing.
- **One boolean for all freshness checks**: rejected. Images and orphans have
  different false-positive profiles and different remediation costs; they
  need independent rollout.
- **Fetching remote images to verify existence**: rejected. Determinism
  (ADR 0003) forbids network-dependent verdicts; remote targets stay skipped.
- **Recency checks in this ADR** (`maxAgeDays`, last-reviewed metadata):
  deferred to a separate proposal. Date arithmetic and per-type thresholds
  deserve their own design, and conflating them with reachability would blur
  the contract.

## Consequences

- Lane C implements the `freshness` loader fields with the defaults above
  and DOC202 coverage for disabling/expanding entry points. Lane D implements image-node
  collection, the reachability pass, DOC009 image wording, and DOC303.
- The README diagnostics table gains DOC303 only when Lane D ships the
  engine code; this ADR only reserves the ID (verified unused: no DOC303
  reference exists in code, schema, or docs).
- Deferred without prejudice: raw HTML image sources, alt-text rules,
  per-documentType orphan scoping, and recency/age checks.
