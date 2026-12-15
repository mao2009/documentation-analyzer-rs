# oss-pce-cd-bios read-only survey (Round-2 Lane E, reuses Issue #6)

- Survey method: shallow clone, no submodules —
  `git clone --depth 1 --no-recurse-submodules https://github.com/mao2009/oss-pce-cd-bios`
  into `/tmp` (survey-only copy; the live tree was never touched, `./rom/` never
  accessed, no submodules exist — the repo has no `.gitmodules`).
- Surveyed HEAD: `06edc14a61daa73f3bd2d3c18644faf3228bd43e`
  (Round-4 lane merge; a branch HEAD, **not** `main` — counts below are live values
  at this HEAD, distinguished from the dated historical snapshots in `docs/status.md`).
- No issues or PRs opened anywhere. No ABI verdicts, safety gates, or release gates
  changed (read-only). No commercial/non-public BIOS information is recorded here —
  only public counts, paths, gate states, and toolchain pins.
- Companion trial record: `examples/oss-pce-cd-bios-trial.md`.

## 1. What they already check (`make check`, project verifiers, CI)

`make check` runs four static stages (all fail-closed, host-only except a cc65
assembler probe):

| Stage | Tool | What it verifies |
| --- | --- | --- |
| contracts | `tools/contracts.py` | Research bookkeeping: 81 candidate contracts consistent; BIOS verification `NOT_RUN`; claim statuses limited to `UNKNOWN/HYPOTHESIS/OBSERVED/BLOCKED` (no `VERIFIED` attainable without an executed reference callee) |
| syntax/schema | `tools/check.py` | Python `ast` parse, shell `bash -n`, actionlint on workflows, pinned-assembler probe (`ca65 --cpu huc6280` on `tests/fixtures/opcodes.s`), trusted-main artifact guard, whitespace (`git diff --check`) |
| static rules | `tools/c3_static_check.py` | Production-allowlist static rules (c3) |
| build diff | `tools/verify_build_diff.py` | Debug/release rebuild determinism audit |

Project verifiers (selection; all fail-closed, `BLOCKED`/non-zero on violation):

- `tools/dev_implementations.py` — DEV ledger consistency; prints canonical counts
  (see §2). `tools/reference_jsr_gate.py --check` — execution gate closed
  (`BLOCKED ... jsr_count=0`). `tools/failclosed_gate.py --check` — five PASS lines
  (`makefile-release-stays-blocked`, `spec-release-eligible-false`,
  `dev-callable-zero`, `abi-verified-zero`, `reference-jsr-closed`).
- `tools/failclosed_725p10.py` — P10 supplement (DEV success never promotes to
  release; synthetic/host/docs-only evidence never promotes).
- `tools/release_makefile_guard.py`, `tools/multibank_promotion_gate.py`,
  `tools/reference_4a_gate.py`, `tools/h45_preblock_gate.py`,
  `tools/cdseek_safety_gate.py`, `tools/cdreset_safety_preflight.py`,
  `tools/provenance_guard.py`, `tools/artifact_guard.py` (+ allowlist JSON).
- `tools/public_api_ledger.py` — allowlist builder/validator (uniform
  `WITHHELD`/`PENDING`/`UNVERIFIED`/`BLOCKED` publication vocabulary).
- `tools/g5_harness.py`, `tools/g5_progress_model.py` — define the evidence bar for
  `G5_OBSERVED` (observed + confirmed title evidence; screen change alone never
  counts).

CI (`.github/workflows/`, all read from the survey clone):

- `ci.yml` jobs: `scope` → `provenance` (changed-content guard, pre-execution) →
  `planner` → `host-tests` / `integration-direct` / `static-release` /
  `verify-full` → `verify` + `guard-verify`. Docs-only fast path is disabled: every
  change runs full CI.
- `api-source.yml`: BIOS dev gates (`bios-dev-release-gate-blocked`, `bios-dev`,
  `guard-bios-dev`) + Sigstore attestation gates for the CD_READ verdict
  (`attest-cdread`, `verify-cdread-attestation`, `guard-cdread-verdict`, ...).
  `core-harness.yml` / `core-bcdbin.yml`: pinned-Geargrafx real-core gates
  (informational/required splits per Makefile targets). `nightly.yml`,
  `staging-dev.yml`, `pages.yml`: scheduled, staging-shadow, and site gates.

## 2. Candidate canonical values — FOUND / NOT_FOUND at surveyed HEAD

Live values below were produced by the repo's own tools at the surveyed HEAD, or
read from the cited in-repo source. Historical-snapshot values (dated, superseded)
are quoted only where the docs themselves label them historical.

| # | Candidate value | Verdict | In-repo source of truth (path + format) | Live value at surveyed HEAD |
| --- | --- | --- | --- | --- |
| 1 | DEV-implemented API count | FOUND | `tools/dev_implementations.py` stdout JSON (`dev_rom_callable`) + `src/overrides/slot_*.s` (26 files) + `spec/dev_implementations.json` (slots carrying an `implementation` object) | **26** (historical: 14 @`5a8dc5a`, 18 @`fa694281`, 22 @`233bd189` per `docs/status.md`) |
| 2 | Unimplemented stub count | FOUND | Same tool (`dev_rom_unimplemented` = 81 − implemented) | **55** (historical 67 / 63 / 59) |
| 3 | Total API count | FOUND | `spec/api_slots.json` (`slots` ids 0–80 contiguous, verified) + `spec/dev_implementations.json` (81 rows) + `docs/api-inventory.md` §"Main BIOS jump-table candidates (81)" | **81** |
| 4 | VERIFIED ABI count | FOUND | `tools/dev_implementations.py` (`abi_verified`) + `tools/contracts.py` ("BIOS verification NOT_RUN") + `docs/abi-contracts.md` (all slots `UNVERIFIED`; "`VERIFIED` は台帳に存在しない") | **0/81** |
| 5 | DEV_CALLABLE count | FOUND | Same tool (`dev_callable_approved`, `owner_approved`) + all 81 ledger `state: NOT_READY` + `docs/status.md` ("Owner-approved DEV_CALLABLE **0**") | **0** (26 implementation objects exist, 0 owner-approved — different axes, not a contradiction) |
| 6 | Allowed JSR count | FOUND | `spec/reference_jsr_gate.json` (single slot-`$01` entry, `execution: BLOCKED`, `release_eligible: false`) + `tools/reference_jsr_gate.py --check` (`BLOCKED ... jsr_count=0`) | **0/81** (every slot defaults BLOCKED) |
| 7 | `release_eligible` | FOUND | `spec/dev_implementations.json` top-level `release_eligible: false` + `tools/failclosed_gate.py` (`spec-release-eligible-false`) + `tools/release_makefile_guard.py` (`makefile-release-stays-blocked`) | **false** |
| 8 | `G5_OBSERVED` | FOUND (prose only) / machine-readable single source NOT_FOUND | Prose `false` in `README.md`, `docs/status.md`, per-issue contracts; bar defined in `tools/g5_harness.py` + `tools/g5_progress_model.py`. No JSON field carries it — do not invent one. | **false** |
| 9 | Geargrafx fixed SHA | FOUND | `tools/dependencies.json` (`geargrafx.revision`, full 40-hex + tarball SHA-256) | `b49ae82a012eade566d72e9d61c9d95a5caa4da3` (short `b49ae82a` in docs) |
| 10 | cc65 fixed SHA | FOUND | `tools/dependencies.json` (`cc65.revision`, full 40-hex + tarball SHA-256) | `71746c829e77f74c2b601a7d16821170c2610df3` (short `71746c8`/`71746c829` in docs) |
| 11 | API slot IDs | FOUND | `spec/api_slots.json` (`id` 0–80, `candidate_name`; entry formula `$E000 + 3*slot` in `docs/api-inventory.md`) | 0–80 contiguous (81) |
| 12 | impl/verification contracts | FOUND | `spec/api_contracts.json` (claim ledger: `UNKNOWN/HYPOTHESIS/OBSERVED/BLOCKED`, verification `NOT_RUN`), `spec/c3_static_contracts.json`, `spec/blackbox_contracts.json` + overlay/schema, `spec/measurement_points.json` + `.review`, `spec/reference_jsr_gate.json`, `spec/write_path_inventory.json`; validators `tools/contracts.py`, `tools/c3_static_check.py`, `tools/measurement_evidence.py` | ledgers present; verification axis `NOT_RUN` everywhere |
| 13 | Safety-gate states | FOUND | `tools/failclosed_gate.py --check`, `tools/failclosed_725p10.py`, `tools/reference_jsr_gate.py --check`, plus §1 gate tools; `spec/reference_jsr_gate.json` hazard controls (`H1–H7`); `docs/abi-verification-tiers.md` (state vocabularies) | all gates closed / PASS (see §1); JSR 0/81, VERIFIED 0/81, release refused |

NOT_FOUND (recorded, not invented): no machine-readable `G5_OBSERVED` field; no
per-slot JSR allowlist beyond the single slot-`$01` BLOCKED restatement (all other
slots BLOCKED by default); no commercial-BIOS-derived values of any kind (by their
design — nothing here fills that gap).

Snapshot-vs-live discipline (their docs require it, and so does this survey):
`docs/status.md` labels dated figures historical (`5a8dc5a` 2026-11-06: 14/81;
`fa694281` 2026-11-18: 18/81; `233bd189` 2026-12-01: 22/81) and names the live
branch revision separately (26/81 + 55 stubs). The surveyed HEAD `06edc14` likewise
postdates `main`; its 26-implementation / 0-DEV_CALLABLE reading is a branch-live
value, not a `main` value. Any formal CI must resolve values at a pinned commit,
never by mixing snapshot prose across revisions.

## 3. Overlap analysis — what duplicates our tool vs adds value

Duplicates (their checks already cover; our tool would re-state, not add):

- Whitespace discipline (`git diff --check` inside `tools/check.py`) — overlaps our
  hygiene-adjacent diagnostics without semantic gain.
- Python/shell syntax + workflow-schema checks (their `check.py`) — same class as
  our contract-file validation; running ours on their tree adds nothing here.
- Claim-vocabulary enforcement (`tools/contracts.py`: no `VERIFIED` without executed
  callee) — semantic and project-specific; our generic section/metadata rules cannot
  express it. No overlap, but also no substitution in either direction.

Adds value (gaps our tool fills — demonstrated in the trial, not hypothesized):

- Markdown link + anchor checking over `docs/`: their `tools/check_pages.py`
  validates the generated `site/` HTML only; nothing checks `docs/*.md`
  cross-references. Trial true positive: `docs/cd-read-contract.md:138` links
  `abi-contracts.md#cd_read--slot-03-candidate-e009`, but `docs/abi-contracts.md`
  exposes only three sections — stale anchor, caught by our `DOC009`.
- Placeholder hygiene (`TODO`/`TBD`/`FIXME`/`XXX`, our `DOC011`): their tree carries
  live `TBD`s (e.g. `docs/47-ex-scrmod-contract.md:255,298,315`,
  `docs/review-finding-taxonomy-865.md:337`) that no project verifier flags.
- Structural-drift detection on long-lived ledgers: dangling edit leftovers the
  trial surfaced by inspection alongside our run (garbled
  "(2026-12-10).json`" fragment in `docs/api-inventory.md:9`; bare lowercase
  "this revision: ..." stamp lines in five files — see trial record §4).

Known limits of our tool on their tree (trial-measured, §4 of trial record):

- Required-section rules (`DOC002` ×585) are shape mismatches against a trial
  contract, not defects — their docs follow per-ledger schemas, not ours.
- `allowEmptySections:false` misfires on container headings (`DOC003` ×94):
  a `##` directly followed by `###` subsections with full bodies reads as "empty".
- Link checks must run at the repo root with the full tree: a partial copy turns
  every out-of-sample link into a `DOC009` false positive (13/14 in the first trial
  pass; resolved by copying the full public `docs/` set).

## 4. Recommendation — source acquisition for formal CI + auxiliary-only status

- Source acquisition: **pin-SHA tarball fetch at CI time** (their own
  `tools/dependencies.json` pattern: fixed revision + archive SHA-256 over
  `codeload.github.com` tarballs, verified before use), **not** a git submodule and
  **not** a vendored install. Rationale: no submodule exists upstream to pin
  (`--no-recurse-submodules` was a no-op — there is no `.gitmodules`); tarballs
  keep the consuming repo free of their history/ROM-adjacent paths (`./rom/` must
  never be fetched); SHA-256 gives content integrity beyond a tag.
- Scope the acquisition to **public docs + specs only** (`docs/**/*.md`,
  `spec/*.json`, root READMEs/LICENSE) — exactly the trial's copy set. Exclude
  `src/`, `tools/`, `tests/`, `site/`, `assets/`, `.github/`, and absolutely
  `./rom/` or any binary blob.
- Formal CI on that acquisition must stay **auxiliary (non-required, informational
  only)** until all of the following hold: (a) a jointly agreed contract exists
  (their ledgers use per-document schemas; our generic `Current`/`Evidence`
  sections do not apply — 585/700 trial diagnostics prove the mismatch); (b) the
  `DOC003` container-heading behavior is fixed or the rule is scoped per doctypes;
  (c) values are resolved at a pinned commit with snapshot-vs-live labeling
  (their branch HEADs routinely run ahead of `main`, e.g. 26 vs 22 implementations);
  (d) their maintainers opt in (Issue #6's own boundary: never modify third-party
  repos; enforcement without consent becomes drive-by CI).
- Until then: keep this survey + trial as the standing evidence (re-run read-only
  against a fresh shallow clone when their `main` moves), and treat our tool's
  role as drift/anchor/placeholder radar — the three demonstrated catches — not as
  a verdict on their ABI, safety, or release posture, which remain their closed
  gates' exclusive domain.
