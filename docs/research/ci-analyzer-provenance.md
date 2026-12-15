# CI analyzer provenance: does the candidate-built binary verify the trusted contract? (R5, read-only, Issue #12)

- Scope: investigation only. No code, contract, or workflow changes in this lane.
- Method (all reads against this worktree, `r4/lane-d` @ `9e012dd` lineage):
  `.github/workflows/ci.yml` (`self-check` job), `docs/adr/0002-trust-boundary.md`,
  `docs/adr/0005-r11-trust-boundary.md`, `crates/documentation-analyzer/src/evasion.rs`
  (`check_against_trusted`), `crates/documentation-analyzer/src/lib.rs` (call site),
  `crates/documentation-analyzer-cli/src/main.rs` (trusted-contract loading),
  `crates/documentation-contract/src/lib.rs` (loader strictness).
  Overlap checked against Issues #3, #4, #11. No new issues created.
- Relation to prior work: `docs/research/ci-trust-boundary.md` (Issue #11) reached the
  same core finding; this note re-verifies it against the current tree for Issue #12 (R5)
  and records the pinning evaluation with line evidence.

## 1. Answer: yes — the current pipeline lets a candidate-built analyzer verify the trusted contract (self-grading)

CI `self-check` (`ci.yml`) checks out the candidate revision, runs `cargo build --workspace`,
then uses **that freshly built binary** for both the worktree check and the trusted pass:

- `check --root . --contract documentation.contract.json` (candidate contract, candidate tree), then
- `check --root . --contract ... --base origin/main --trusted-contract /tmp/trusted-contract.json`,
  where the trusted file comes from `git show 'origin/main:documentation.contract.json'`.

The comparison itself (`lib.rs:268-269`) calls `evasion::check_against_trusted` whenever
`--trusted-contract` is present, regardless of diff emptiness (ADR 0005). The CLI loads the
trusted file caller-supplied (`main.rs:194-205`); nothing checks *who built the binary doing
the comparing*.

## 2. Quantified gap (exact mechanism, not a metaphor)

Everything in the trusted pass executes inside code compiled from **candidate** sources.
A candidate branch can therefore, in a single commit:

1. Neuter `evasion::check_against_trusted` (return `()`), suppress any of
   DOC201/DOC202/DOC203/DOC205/DOC206, or weaken the `documentation-contract` loader —
   and still print `OK: no diagnostics`.
2. Satisfy the only tripwire on analyzer-source tampering contractually: the repo contract
   maps `crates/*/src/**` to the `architecture-change` requirement (DOC101: an ADR must be
   added-or-modified), and `protected.paths` lists `crates/*/src/**`. But `change_kind_ok`
   accepts `Added`, so an attacker satisfies DOC101 in the same commit with a throwaway ADR.
   The loop is self-closing: **there is no binary-integrity check anywhere in the pipeline**.
3. Note the asymmetry in `lib.rs:303-307`: without a trusted contract, any protected-path
   touch is fail-closed DOC206 (`check_baseline_and_exceptions`); *with* a trusted contract,
   "the comparison above … decides" — i.e. the candidate-controlled comparison is the sole
   decider exactly when it matters most.

Net: the design catches **honest-but-sloppy** relaxation (the common case) and is **bypassable
by an adversarial** candidate (the case the trust boundary is named after). This matches the
documented limit in ADR 0002 ("Consequences": Owner approval remains enforced by forge
controls, which the tool cannot forge-proof on its own) — the gap is acknowledged, but CI's
green check still *looks like* verification to a casual reader (README "Trust limits" partially
mitigates this by stating the limits).

## 3. Pinned trusted-analyzer binary: evaluation (no implementation)

Option under test: build the trusted-pass binary from `main` once, pin its SHA, and run the
`--trusted-contract` comparison with it instead of (or in addition to) the candidate binary.

| Aspect | Effect |
| --- | --- |
| Closes adversarial self-grading | Yes for the contract-diff: candidate code no longer executes during the trusted comparison. |
| Provenance regress | The pin (SHA, artifact location) itself lives somewhere the candidate can influence unless branch protection / forge rules guard it. Without that, the pin just moves the trust anchor. Root of trust remains forge controls (same conclusion as ADR 0002). |
| Version skew (demonstrated, not hypothetical) | `documentation-contract` uses `#[serde(deny_unknown_fields)]` (e.g. `contract/src/lib.rs:26,51,119,127,133,143,150,160,176,184,193,209,218`) and rejects `schemaVersion > 1` (`lib.rs:286`). A trusted binary built from an older `main` **hard-fails** on a candidate contract that legitimately adds a field, blocking valid evolution. Reverse skew (new trusted binary, old candidate contract) risks missing new relaxation shapes. |
| First introduction | Bootstrapping recurses: with no trusted binary yet, introduction still needs Owner review — same rule as the no-base-contract case already in `ci.yml`. Consistent, but must be written down, not assumed. |
| Determinism cost | SHA pinning is only meaningful with reproducible builds; otherwise every toolchain bump invalidates the pin and someone must re-bless it (a new social-engineering target). |
| Comparison-surface versioning | The comparison surface (`check_against_trusted` field list) is itself versioned code, so "same contract, different verifier" is not a neutral substitution: field/ID/severity drift between revisions turns the trusted pass fail-closed on legitimate PRs or fail-open on new relaxation shapes. |

What breaks, concretely, if candidate and trusted analyzers differ: any field/ID/severity drift
between the two revisions turns the trusted pass fail-closed on legitimate PRs (parse error on
unknown fields) or fail-open on new relaxation shapes the old binary does not compare.

## 4. Recommendation (no implementation in this lane)

Do not swap the candidate-built trusted pass for a pinned binary in this lane. The safer shape,
if pursued, is **dual-binary**: the pinned `main`-built binary performs *only* the
trusted-contract diff (small, stable surface), while the candidate binary performs the full
worktree check — plus a documented skew policy (trusted binary must parse the candidate
contract or the job fails with "re-pin required", never with a silent pass). Even then, pin
storage and re-blessing remain forge-control problems, not tool problems.

## 5. Transfer (concrete next step, no new issues created here)

- Primary: **Issue #3** — its scope explicitly names adversarial trust-boundary shapes
  (malicious trusted-base specification, rename-based protection bypasses, fetch fail-soft
  gaps); that is where this note belongs. Proposed next step: a follow-up decision record
  under #3 on analyzer-binary provenance (dual-binary vs document-and-accept), including the
  skew and re-blessing rules above.
- Cross-reference: **Issue #4** (sibling failure mode: trusted-base fetch missing/tampered)
  and **Issue #11** (parent Lane D research this lane re-verifies; Issue #8 already defers
  "Full trust boundary -> #3" per the prior note).
- Default taken: transfer, not implementation.
