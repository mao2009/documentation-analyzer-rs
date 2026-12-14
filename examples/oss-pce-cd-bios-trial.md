# Trial record: our analyzer vs a copy of oss-pce-cd-bios public docs

- Lane E trial measurement (read-only; reuses Issue #6, no new issue).
- Our binary: `documentation-analyzer` built in this worktree
  (`cargo build`; `target/debug/documentation-analyzer`).
- Target: a **copy** in `/tmp/oss-pce-trial/` — full public `docs/**/*.md`
  (294 files), root `README.md`, `readme.jp.md`, `LICENSE`. The live upstream tree
  was never touched; `spec/`, `tools/`, `src/`, `tests/`, `site/`, `assets/`,
  `.github/`, `./rom/`, and all binary blobs were excluded from the copy.
- Trial contract (`/tmp/oss-pce-trial/trial.contract.json`, not committed anywhere):
  doctypes `ledger-note` (`docs/*.md`, `docs/**/*.md`; required sections
  `Current`, `Evidence`; `allowEmptySections: false`; banned `TODO/TBD/FIXME/XXX`)
  and `readme` (`README.md`, no required sections). The contract is deliberately
  generic — mismatch against their per-ledger schemas is expected and measured.
- Upstream HEAD surveyed: `06edc14a61daa73f3bd2d3c18644faf3228bd43e`
  (shallow, `--no-recurse-submodules`; repo has no `.gitmodules`).

## 1. Result numbers

- Command: `documentation-analyzer check --root /tmp/oss-pce-trial
  --contract /tmp/oss-pce-trial/trial.contract.json --format json`
  (contract pre-validated: `validate-contract` → `contract OK: schemaVersion=1,
  2 documentTypes, 0 changeRequirements`).
- Runtime: **0.787 s** (single run; 294 files; user 0.780 s, sys 0.007 s).
  Exit code **1** (violations found — expected for a shape-mismatched trial).
- Diagnostics by ID (total **700**, all `error` severity under the trial contract):

| ID | Count | Meaning in this trial | Assessment |
| --- | --- | --- | --- |
| `DOC002` | 585 | Missing `Current`/`Evidence` sections | Trial-contract artifact (their docs use per-ledger schemas). Expected; not defects. |
| `DOC003` | 94 | "Empty section" | Tool false positives (see §3): container `##` headings directly followed by `###` subsections with full bodies. |
| `DOC009` | 14 | Broken link / anchor | 13 copy-scope artifacts (targets live in `spec/`/`tools/`/`site/`/`.github/`/`CONTRIBUTING.md`, outside the docs-only copy — each verified `EXISTS` in the full survey clone) + **1 real** (§2, finding 3). |
| `DOC011` | 7 | Banned placeholder | Mixed: 3 genuine `TBD`/`TODO` + 2 intentional upstream quotations + 2 shorthand (see §3). |

- False-positive accounting: 585 + 94 + 13 = **692/700** attributable to trial
  method (generic contract, container-heading handling, docs-only copy scope) or
  intentional upstream quotation — each class verified by re-checking the full
  survey clone. **8/700** carry signal (1 stale anchor + placeholder hygiene).

## 2. Concrete real inconsistencies (with file + line evidence)

All verified present in the full survey clone at the surveyed HEAD (not copy
artifacts). Quoted fragments are structural, not BIOS content.

1. **Garbled cross-reference fragment** — `docs/api-inventory.md:9` ends with:
   "Separately, Snapshot: main `d00af136` (2026-12-10).json` (JSR axis per
   `spec/reference_jsr_gate.json`)..." — a dangling "`.json`" backtick fragment,
   i.e. a truncated filename reference (neighboring ledgers cite
   `spec/dev_implementations.json`). Structural leftover of a branch edit.
2. **Dangling lowercase stamp lines** — the bare single-line paragraph
   "this revision: DEV implementation count 26/81, 55 stubs." appears outside any
   section in five files: `docs/README.md:17`, `docs/api-inventory.md:14`,
   `docs/building.md:179`, `docs/system-card-rom.md:24`, `docs/testing.md:14`.
   Branch-revision stamp drift: the same 26/81 figure is stated in-section in
   `docs/status.md:40`, so these look like merge leftovers rather than live values.
3. **Stale anchor (caught by our tool, DOC009 true positive)** —
   `docs/cd-read-contract.md:138` links
   `abi-contracts.md#cd_read--slot-03-candidate-e009`, but `docs/abi-contracts.md`
   contains only three sections (`## 公開する状態`, `## 公開しない情報`,
   `## 未確定事項`) — the anchor does not exist. Their own `tools/check_pages.py`
   validates generated `site/` HTML only, so no project verifier covers
   `docs/*.md` anchors; this is the demonstrated added value (see survey §3).

Deliberately NOT flagged as an inconsistency (snapshot-vs-live discipline):
`docs/api-inventory.md:9` ("all 81 ledger rows keep `state: NOT_READY`") vs
`docs/status.md:40` ("26/81 DEV implementations") is **not** a contradiction —
`state` (approval axis) and implementation-object presence (work axis) are separate
by design (`tools/dev_implementations.py` at this HEAD: `not_ready: 81`,
`dev_rom_callable: 26`, `dev_callable_approved: 0`). A naive cross-doc equality
check would false-positive here; any formal CI rule must compare within one axis
at one pinned commit.

## 3. DOC003 / DOC011 sampling notes (tool behavior, not upstream defects)

- `DOC003` ×94 sampled (12 shown in analysis): every sampled case is a container
  heading — e.g. `docs/55-ex-irqoff-contract.md:85` (`## 3. ABI contract tables`
  followed by `### 3.1` + full tables) and `docs/173-safety-monitor-limits.md:22`
  (followed by two `###` subsections with full bodies). Our
  `allowEmptySections:false` counts only direct body text, so nested-section style
  reads as empty. Recommendation: fix or scope this rule before any formal CI.
- `DOC011` ×7: genuine — `docs/47-ex-scrmod-contract.md:255` ("TARGET TBD"),
  `:298`, `:315` ("body depth TBD"), `docs/research/geargrafx-1810-ab-2026-12-14.md:142`
  ("cheats TODO"), `docs/review-finding-taxonomy-865.md:337` ("name TBD").
  Intentional-quotation (would need an allowlist, not a defect):
  `docs/research/150-cd-play-abi.md:42,92` ("XXX: really?" quoted from upstream
  HuCC and explicitly discussed) and `docs/research/cd-stat-contract.md:90`
  (describes a `TODO` inside upstream Hu-Go code as evidence of incompleteness).

## 4. Reproduction steps (read-only)

```sh
git clone --depth 1 --no-recurse-submodules \
  https://github.com/mao2009/oss-pce-cd-bios /tmp/oss-pce-cd-bios-survey
mkdir -p /tmp/oss-pce-trial/docs
cp /tmp/oss-pce-cd-bios-survey/README.md \
   /tmp/oss-pce-cd-bios-survey/readme.jp.md \
   /tmp/oss-pce-cd-bios-survey/LICENSE /tmp/oss-pce-trial/
(cd /tmp/oss-pce-cd-bios-survey/docs && find . -name '*.md' \
  | tar -cf - -T - | tar -xf - -C /tmp/oss-pce-trial/docs)
# write the trial contract as above, then from this worktree:
cargo build
./target/debug/documentation-analyzer validate-contract \
  --contract /tmp/oss-pce-trial/trial.contract.json --root /tmp/oss-pce-trial
time ./target/debug/documentation-analyzer check \
  --root /tmp/oss-pce-trial --contract /tmp/oss-pce-trial/trial.contract.json \
  --format json
```

Expected: exit 1, ~700 diagnostics with the ID distribution in §1
(exact counts may shift as their `main` moves; re-pin the HEAD when comparing).
No writes to either repository's live tree occur at any step.
