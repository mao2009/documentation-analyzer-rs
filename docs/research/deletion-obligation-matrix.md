# Deletion-obligation matrix + YAML-budget residue (R6, read-only, Issue #12)

- Scope: investigation only. No behavior changes in this lane. Anything below that is not an
  obvious implementation bug against the finalized spec (contract + ADRs + `explain` texts) is
  recorded as Owner-decision / FOLLOW-UP with a transfer suggestion. No new issues created.
- Method (all reads against this worktree, `r4/lane-d` @ `9e012dd` lineage):
  `crates/documentation-analyzer/src/change.rs` (deletion filter, DOC108 emission,
  `change_kind_ok`), `crates/documentation-analyzer/src/git.rs` (diff statuses,
  `--no-renames`), `documentation.contract.json` (sole `changeRequirement`), `explain`
  texts for DOC101/DOC102/DOC108, plus `markdown.rs` (`yaml_budget_exceeded`), `rules.rs`
  (DOC006 refusal), `freshness.rs` (YAML pre-scan → DOC302) and the existing tests for the
  D-3 residue check.
- Relation to prior work: `docs/research/deletion-obligation-and-yaml.md` (Issue #11) holds
  the original measurements and matrix; this note re-verifies both against the current tree
  for Issue #12 (R6 + D-3 residue).

## D-2. Deletion-obligations matrix (current vs desirable)

Only one `changeRequirement` exists in the repo contract: `architecture-change`
(`when: crates/*/src/**`, `require: {documentType: adr, change: added-or-modified}`).
DOC108 is emitted solely from `change.rs` (deleted-status loop); `adr.rs` contains no DOC108
emission. All four rows below are fail-closed `Severity::Error` where they fire (exit
non-zero via the normal error-diagnostic path); "silent" means no diagnostic at all.

| Case | Current behavior (evidence) | Desirable (open question → Owner-decision / FOLLOW-UP) |
| --- | --- | --- |
| Source deletion (e.g. `crates/*/src/**` file deleted) | **Silent.** Deleted statuses are filtered out of triggers: `change.rs` (`triggered` collection filters `c.status != ChangeStatus::Deleted`); the `obligation_matrix_added_modified_deleted` test asserts a deleted trigger fires neither DOC101 nor DOC102. Deleting source imposes no doc obligation. Partial mitigation exists: DOC009 still flags dangling links from surviving docs. | Arguably deletion of documented behavior should require a doc update (stale references linger). But no spec text mandates it, so this is a semantic addition, not a bug fix. **Transfer → Issue #2** (required documents / traceability; Owner's pick vs freshness handling). |
| API deletion | **Silent / out of scope.** The tool has no API-surface concept: requirements match path globs only (`change.rs::matches`), and no diagnostic extracts or tracks public APIs. Same silent path as source deletion. | API-aware obligations would be a new feature (API surface arguably belongs to the sibling architecture analyzer; per `AGENTS.md` that repo must not be touched here). Explicitly out of scope unless the Owner charters it. **Transfer → Issue #2** (FOLLOW-UP; no implementation). |
| File move / rename | **DOC108 error on the delete side.** `git.rs:252` passes `--no-renames`, so a rename surfaces as an Added + Deleted pair (`git.rs:139` comment; test `rename_under_no_renames_is_added_plus_deleted` pins this); the Deleted side fires DOC108 when the path matches a document type, while the Added side can satisfy obligations (`rename_added_plus_deleted_satisfies_obligation_and_fires_doc108`: DOC108 fires, DOC101 stays silent). Note `change_kind_ok` still lists a `Renamed` arm that is unreachable under `--no-renames` (dead but harmless). Delete-without-added-side additionally fires DOC101 (`rename_delete_without_added_side_still_fires_both_doc108_and_doc101`). | A pure content-identical move arguably should not be an error, while move+modify and delete+recreate-with-changes should be. Distinguishing them needs blob-hash comparison at base — new logic, Owner-decision. **Cross-ref → Issue #3** (its scope covers rename-bypass shapes and DOC108 hardening). |
| Doc deletion (classified doc removed) | **DOC108 error, fail-closed** (`change.rs` deleted-status loop; test `deleted_document_emits_doc108` asserts `Severity::Error`; non-document deletions stay silent per `deleted_non_document_emits_no_doc108`). A delete side alone can never satisfy an obligation (no `Deleted` arm in `change_kind_ok`). | Current behavior already matches the strict reading ("deletion is never a satisfying update"; `explain DOC108`: "do not delete ADRs; supersede them"). No change proposed; recorded here so the strictness is explicit and reviewable. |

Obvious-bug check against the finalized spec: **none of the four rows is an obvious bug**.
The spec (contract + ADRs + `explain` texts) mandates DOC108 for deleted classified docs and
is silent on source/API-deletion obligations; the rename Added+Deleted shape is the documented
consequence of `--no-renames`, not a defect. Hence all non-strict rows above default to
Owner-decision / FOLLOW-UP (default home **Issue #2**, move/DOC108 cross-ref **Issue #3**),
per instructions. No implementation in this lane.

## D-3 residue. Merged YAML budget guard vs the earlier D-3 measurements

The guard proposed by the earlier D-3 review is now merged (follow-through under Issue #11):

- `markdown.rs:66-146`: `yaml_budget_exceeded` textual pre-scan — raw block ≤ 64 KiB
  (`MAX_YAML_BLOCK_BYTES`), alias references ≤ 1000 (`MAX_YAML_ALIASES`), nesting depth
  (flow brackets outside quotes, or block indent/2) ≤ 200 (`MAX_YAML_DEPTH`). Over-cap input
  is refused **before parsing**, never silently skipped.
- Front-matter path: `markdown.rs:307-310` refuses first, then parses; `rules.rs:349-369`
  turns a refusal into fail-closed **DOC006** (`front matter refused …`, `Severity::Error`,
  `path` = the document, `line` 1).
- Value-source path: `freshness.rs::load_source_value` pre-scans the raw text identically and
  returns `Err("yaml source refused (…)")`, which surfaces as fail-closed **DOC302**
  source-level detail (`push_source_error`: error on the `source.file` path, no line, never a
  silent pass). JSON sources are unaffected (separate parser, no alias/nesting expansion).

Against the earlier demonstrated blowups (fixtures in `/tmp`, never committed; release binary
of the pre-guard worktree):

| Earlier fixture (all under the 2 MiB cap) | Then (pre-guard) | Now (guarded) |
| --- | --- | --- |
| Alias bomb: 1 KB anchor × 200K aliases (1.40 MB) | 5.9 s / 613 MB RSS | Refused pre-parse: block > 64 KiB **and** aliases ≫ 1000 |
| Alias bomb (small): 100 B anchor × 20K aliases (0.14 MB) | 0.5 s / 17 MB | Refused pre-parse: aliases ≫ 1000 |
| Deep nesting: 100K `{a: …}` depth (0.50 MB) | 60.9 s / 44 MB | Refused pre-parse: depth ≫ 200 |
| Deep nesting: 10K depth (debug, 0.05 MB) | 1.5 s / 13 MB | Refused pre-parse: depth ≫ 200 |

Every earlier fixture trips at least one budget leg, most trip two. The scaling that made the
risk material (superlinear time, ~10× input → ~100× time; 1.4 MB → 613 MB RSS) is now cut off
before `serde_yaml` materializes a `Value` on either YAML path. (Multi-document YAML sources
remain rejected separately; `serde_yaml 0.9.34+deprecated` pin unchanged.)

Residual risk and recommendation: **residual risk is low but nonzero in principle** — the
pre-scan is a heuristic estimator (block indent/2, flow-bracket counting outside quotes), not
a parser-enforced limit, so a pathological input shaped to stay just under all three legs
while still expanding adversarially cannot be ruled out by inspection alone. **No further work
is warranted without a reproducer that beats the guards** (default taken): any follow-up must
start from a concrete over-capacity input that passes `yaml_budget_exceeded` yet exhausts
time/memory, measured with the release binary as before. Suggested home if such a reproducer
appears: parent Issue #11 FOLLOW-UP (no new issue created here); cross-ref Issue #10 (owns the
DOC302 value-source path).

## Transfers (no new issues created here)

- Move/rename semantics and any DOC108 refinement → **Issue #3**.
- Source-deletion staleness obligations → **Issue #2** (Owner's pick vs freshness handling).
- API-deletion tracking → explicitly out of scope unless Owner charters it (noted under #2).
- YAML-guard reproducer (only if one is found) → **Issue #11** FOLLOW-UP, cross-ref **#10**.
