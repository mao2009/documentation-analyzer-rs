---
id: 0006
status: proposed
date: 2026-12-14
---

# 0006 Structured-Data Consistency

## Context

Many documentation claims repeat values owned by structured sources inside the
same repository: crate versions in `Cargo.toml`, endpoint paths in an OpenAPI
file, default flags in a YAML config. The prose rots while the source moves on,
and no current contract field can catch it. Schema v1 enforces document
structure, metadata, lifecycle, and link integrity (DOC009/DOC301), but has no
value-level check. Issue #10 scopes this work (MVP plus Phase 3): compare
structured source values against regex-captured doc claims, report mismatches
as a new diagnostic, and separate archived records from live claims. Issue #9
(brevity, duplication) is explicitly non-overlapping: this ADR is about value
consistency, not prose shape.

## Decision

Add two backward-compatible, OPTIONAL contract additions. `schemaVersion`
stays `1`: old contracts without the new fields load exactly as before, and
every new field defaults to "feature off". (Because the Rust model uses
`deny_unknown_fields`, Lane C must add the fields to the loader; "backward
compatible" means old files keep working, not that old binaries read new
files.)

### 1. `valueAssertions`: source value vs doc claim

New optional top-level array. Absent or empty means the feature is off.

```json
"valueAssertions": [
  {
    "id": "api-version",
    "source": { "file": "Cargo.toml", "pointer": "/package/version" },
    "claim": {
      "documentType": "api",
      "pattern": "API version:\\s*([0-9]+\\.[0-9]+\\.[0-9]+)"
    }
  }
]
```

Exact field contract Lane C must implement (all names camelCase, matching
existing style):

| Field | Type | Required | Rule |
|-------|------|----------|------|
| `id` | string | yes | Non-empty, unique across `valueAssertions`. Load error on duplicate. Kebab-case recommended, not enforced. |
| `source.file` | string | yes | Repo-relative literal path, not a glob. Same `..`/absolute rejection as all other path fields. The file must live in-repo; network sources never exist. |
| `source.pointer` | string | yes | JSON Pointer (RFC 6901) subset: `/a/b/0` segments with `~0`/`~1` unescaping. Must resolve to a single scalar (string, number, boolean). The empty pointer (whole document) is a load error. |
| `source.format` | `"json"` \| `"yaml"` | no | Optional. When absent, inferred from extension: `.json` to JSON, `.yaml`/`.yml` to YAML. Unknown extension with no explicit format is a contract load error (fail-closed). `toml` is a reserved value rejected at load until implemented (see deferred list). |
| `claim.documentType` | string | yes | Must reference a known `documentTypes[].name`, mirroring `changeRequirements` validation. Unknown name is a load error. |
| `claim.pattern` | string | yes | Regex with exactly one capture group; the group is the claimed value. Invalid regex or a group count other than one is a load error (`captures_len() == 2`). |
| `claim.match` | `"every"` | no | Default `"every"`, the only MVP value. Every captured value in every in-scope document must equal the source value. Documents with zero matches pass silently (no coverage obligation in MVP). |

Comparison semantics Lane D must implement:

- The pointer must resolve to a scalar. Missing pointer target, `null`, or an
  object/array target is a check-time DOC302 source-level error (fail-closed:
  the source file can change independently of the contract, so this cannot be
  a pure load-time check).
- Canonical rendering of the source scalar: strings as-is; integers in
  shortest decimal form; floats in shortest round-trip form; booleans as
  `true`/`false`. Comparison against the capture is byte-exact: no trimming,
  no case folding, no `v`-prefix or unit normalization (`v1.2.3` differs from
  `1.2.3`).
- Claim scanning uses pulldown-cmark events per ADR 0001. Matches inside
  fenced code blocks and inline code spans never count (same exemption model
  as DOC011).
- Multi-document YAML sources are rejected with a source-level DOC302.
- All diagnostics sort by (rule, path, line) per ADR 0003; a missing line
  sorts as 0.

### 2. New diagnostic DOC302

Severity Error. Field mapping onto the existing `Diagnostic` shape:

- `id`: `DOC302`. `severity`: Error.
- `path`: the claiming document; for source-level failures (missing source
  file, unresolvable pointer, non-scalar target) the `source.file` path with
  no line.
- `line`: the capture line; absent for source-level failures.
- `document_type`: the assertion's `claim.documentType`.
- `expected`: canonical source value (source-level failure: description of
  the failure, e.g. `readable scalar at Cargo.toml#/package/version`).
- `actual`: the captured claim string.
- `contract_ref`: `valueAssertions[<id>]`.
- `remediation`: fix the document claim or update the structured source.
- Message shape: `value mismatch (api-version) in docs/api/version.md:12:
  expected '0.4.1' from Cargo.toml#/package/version, found '0.3.0'`.

### 3. Historical separation: `historical` flag

New optional `documentTypes[].historical` boolean, default `false`.
Documents of a `historical: true` type are exempt from `valueAssertions`
(and from the ADR 0007 orphan check), but keep every structure check:
sections, metadata, filename, placeholders, links. Rationale: an archive of
past release notes must stay well-formed but must not be rewritten every time
a live value moves on.

Setting `historical: true` on an existing type weakens enforcement, so under
trusted-contract comparison it is a relaxation and must surface as DOC202
(Lane C adds field coverage, following the R1.1 field-by-field rule). A
status-based exemption (e.g. exempting `superseded` documents) was rejected:
status is per-document lifecycle state, it conflates "superseded but still
normative record" with archive collections, and it would need a global status
vocabulary the contract does not have. A path-prefix convention without a
contract field was rejected as implicit.

### 4. Guarantee scope: what this does NOT promise

- Capture is syntactic, not semantic. Any string matching `claim.pattern`
  counts as a claim about the source value, whether or not the author meant
  it that way. Authors disambiguate by tightening the pattern.
- No normalization and no cross-assertion reasoning. Each assertion is
  independent; there is no majority vote and no aggregation.
- Scalar sources only. No object diffing, no list comparison.
- Zero-match documents pass. MVP has no "every live document must state this
  value" obligation.
- In-repo sources only. Nothing is ever fetched over the network.

## Alternatives

- **Semantic (NLP/LLM) claim matching**: rejected. It needs a model or
  network call, violating the no-LLM/no-network rule and the determinism
  guarantee of ADR 0003.
- **Required-claim coverage in MVP** (`minMatches`, "every api doc must state
  the version"): deferred. Coverage needs per-document exemptions to avoid
  false positives; ship equality first.
- **TOML source support in MVP**: deferred. JSON proves the pipeline, YAML
  follows the same `serde_yaml`-to-value path the front-matter parser
  already uses; TOML adds a new parser dependency for unproven benefit.
- **Reverse requirement** ("source file changed, docs must change",
  `changeRequirements`-style): deferred. Worktree value checks already catch
  drift at check time; the reverse direction needs diff plumbing for zero
  demonstrated demand.

## Consequences

- Lane C implements the loader fields, the load-time validations above, and
  DOC202 coverage for `historical` (plus not-a-relaxation treatment for
  adding `valueAssertions`). Lane D implements the check-time pass and DOC302.
- The intended first consumer is the `api` document type showcased in
  `examples/value-contract.json`; that file stays valid under the current
  schema and carries no future fields.
- Deferred without prejudice: TOML sources, required-claim coverage, reverse
  requirements, recency/age checks (recency belongs to a separate proposal;
  "freshness" in ADR 0007 means reachability and existence, not age).
