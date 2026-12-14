# Deletion obligations + YAML resource review (Lane D, R6 — read-only, Issue #11)

- Scope: investigate only. No behavior changes in this lane. Anything below that is not an obvious
  implementation bug against a finalized spec is recorded as an Owner-decision / FOLLOW-UP with a
  transfer suggestion. No new issues created.
- Method: read `crates/documentation-analyzer/src/change.rs` (deletion handling), `git.rs`
  (diff statuses, `--no-renames`), `adr.rs` (DOC103/history vs deletion), the repo
  `documentation.contract.json`, plus `discovery.rs` / `markdown.rs` / `freshness.rs` and the pinned
  `serde_yaml` for the YAML part. Empirical YAML timings use the release binary built from this
  worktree on crafted fixtures in `/tmp` (never committed).

## D-2. Deletion-obligation matrix (current vs desirable)

Only one `changeRequirement` exists in the repo contract: `architecture-change`
(`when: crates/*/src/**`, `require: {documentType: adr, change: added-or-modified}`).
DOC108 ("document deleted") is emitted solely from `change.rs:84-108`; `adr.rs` contains no
DOC108 emission (the single match for "DOC108" there is a module-doc comment, `adr.rs:1`).

| Case | Current behavior (with evidence) | Desirable (open question, Owner-decision) |
| --- | --- | --- |
| Source deletion (e.g. `crates/*/src/**` file deleted) | **Silent.** Deleted statuses are filtered out of triggers: `change.rs:111` (`c.status != ChangeStatus::Deleted`), and the `obligation_matrix` test asserts a deleted trigger fires neither DOC101 nor DOC102. Deleting source imposes no doc obligation. | Arguably deletion of documented behavior should require a doc update (stale references linger). But no spec text mandates it, so this is a semantic addition, not a bug fix. Partial mitigation exists: DOC009 still flags dangling links from surviving docs. |
| API deletion | **Silent / out of scope.** The tool has no API-surface concept: requirements match path globs only (`change.rs:matches`), and no diagnostic extracts or tracks public APIs. Same silent path as source deletion. | API-aware obligations would be a new feature (and API surface arguably belongs to the sibling architecture analyzer; per `AGENTS.md` that repo must not be touched here). Owner-decision. |
| File move / rename | **DOC108 error on the delete side.** `git.rs:252` passes `--no-renames`, so a rename surfaces as an Added + Deleted pair (`git.rs:139` comment); the Deleted side fires DOC108 when the path matches a document type, while the Added side can satisfy obligations (`change.rs` + test `rename_added_plus_deleted_satisfies_obligation_and_fires_doc108`). Note `change_kind_ok` still lists a `Renamed` arm that is unreachable under `--no-renames` (dead but harmless). | A pure content-identical move arguably should not be an error, while move+modify and delete+recreate-with-changes should be. Distinguishing them needs blob-hash comparison at base — new logic, Owner-decision. |
| Doc deletion (classified doc removed) | **DOC108 error, fail-closed** (`change.rs`, test `deleted_document_emits_doc108` asserts `Severity::Error`). A delete side alone can never satisfy an obligation (no `Deleted` arm in `change_kind_ok`), and rename-without-added-side additionally fires DOC101 (`rename_delete_without_added_side_still_fires_both_doc108_and_doc101`). | Current behavior already matches the strict reading (deletion is never a satisfying update). No change proposed; recorded here so the strictness is explicit and reviewable. |

Transfer suggestions (no issues created here): move/rename semantics and any DOC108 refinement
-> **Issue #3** (its scope explicitly covers rename-bypass shapes and DOC108 hardening).
Source-deletion staleness obligations -> **Issue #2** (required documents / traceability) or
**Issue #10** (freshness management), Owner's pick. API-deletion tracking -> explicitly out of
scope for this tool unless the Owner charters it.

## D-3. YAML resource review: serde_yaml usage, caps, and demonstrated blowup

Read paths that parse YAML (pinned `serde_yaml 0.9.34+deprecated` on `unsafe-libyaml 0.2.11`, `Cargo.lock`):

1. Front matter: `markdown.rs:219` (`serde_yaml::from_str::<Value>` on the `split_front_matter` block,
   `markdown.rs:64-93`, which has **no byte cap of its own**). Parse failure is ignored (`if let Ok`),
   i.e. fail-soft toward "no metadata".
2. Structured value sources (DOC302): `freshness.rs:387-391` (single-document stream + `Value`
   materialization; multi-document rejected). Load errors are diagnostics (fail-closed), but only
   **after** the parse cost is paid.
3. Both inputs arrive via `discovery::read_document_text` (`lib.rs:130`, `freshness.rs:370`), capped at
   `MAX_DOCUMENT_BYTES = 2MiB` (`discovery.rs:17`) with metadata pre-check plus a capped
   `take(MAX+1)` read (`discovery.rs:57-103`). So input bytes are bounded; **parse-time CPU/RAM are not**:
   no depth limit, no alias-count limit, and YAML aliases/anchors are fully supported (spec-compliant
   expansion — each alias clones the anchored node).

Cap arithmetic: within the 2MiB budget an attacker can pair a large anchor with hundreds of thousands
of few-byte aliases (e.g. ~0.5MB anchor + ~500K 3-byte `*a` references ≈ 2MB input expanding to on the
order of 10^11 bytes of logical nodes). Memory exhaustion precedes any diagnostic.

Demonstrated with the release binary built from this worktree (fixtures in `/tmp`, not committed):

| Fixture (front matter of a classified doc) | Input | Release time | Max RSS |
| --- | --- | --- | --- |
| Alias bomb: 1KB anchor x 200K aliases | 1.40 MB | 5.9 s | 613 MB |
| Alias bomb (small): 100B anchor x 20K aliases | 0.14 MB | 0.5 s | 17 MB |
| Deep nesting: 100K `{a: ...}` depth | 0.50 MB | 60.9 s | 44 MB |
| Deep nesting: 10K depth (debug build) | 0.05 MB | 1.5 s | 13 MB |

Scaling is superlinear (~10x input -> ~100x time in the debug pairs; the 100K-deep case still costs
61 s optimized), and the alias case converts 1.4MB of input into 613MB RSS — a single crafted doc
below the 2MiB cap can hog a CI runner (time, memory, or both via a tuned combination). A candidate
branch controls the docs the analyzer parses, so this is reachable, not theoretical. Deep nesting did
not crash (no stack overflow observed — libyaml's heap stack absorbs it), so the risk is
exhaustion/slowness, not memory unsafety.

Conclusion: material risk — do **not** claim "no risk". Bounded work proposal (for transfer, not
implemented here): (a) cap front-matter raw bytes far below 2MiB (front matter is metadata; tens of
KiB suffice) with an explicit diagnostic on overflow; (b) pre-scan alias-count and nesting-depth at
the event level before full `Value` materialization, on both the front-matter and value-source paths;
(c) decide fail-open vs fail-closed for over-cap YAML explicitly (fail-closed DOC102/DOC302 risks
blocking legitimate giant sources; fail-open risks silent skips — Owner call). Suggested home: no
existing issue covers YAML resource caps, so record it under the parent **Issue #11** as a new
FOLLOW-UP item (not created in this lane). Cross-ref **Issue #10** (owns the DOC302 value-source path).
