# CI trust boundary: can a candidate-built analyzer verify the trusted contract? (Lane D, R5 — read-only, Issue #11)

- Scope: investigate only. No code, contract, or workflow changes in this lane.
- Method: read `.github/workflows/ci.yml` (trusted-contract step), `docs/adr/0002-trust-boundary.md`,
  `docs/adr/0005-r11-trust-boundary.md`, `crates/documentation-analyzer/src/evasion.rs`
  (`check_against_trusted`), its call site in `crates/documentation-analyzer/src/lib.rs`,
  the CLI wiring in `crates/documentation-analyzer-cli/src/main.rs`, and the contract loader in
  `crates/documentation-contract/src/lib.rs`. Overlap checked against Issues #3, #4, #8. No new issues created.

## 1. How the trusted pass works today

CI `self-check` (`ci.yml`) checks out the candidate revision, runs `cargo build --workspace`,
then uses **that freshly built binary** for both the worktree check and the trusted pass:

- `check --root . --contract documentation.contract.json` (candidate contract, candidate tree), then
- `check --root . --contract ... --base origin/main --trusted-contract /tmp/trusted-contract.json`,
  where the trusted file comes from `git show 'origin/main:documentation.contract.json'`.

The comparison itself (`lib.rs:235-237`) calls `evasion::check_against_trusted` (`evasion.rs:17`)
when `--trusted-contract` is present, regardless of diff emptiness (ADR 0005; `lib.rs` comments).
First introduction (no contract at base) falls back to an Owner-review notice, not approval.

## 2. Core finding: the contract is trusted, the executor is not

Everything above runs inside a binary compiled from **candidate** sources.
A candidate branch can therefore patch the verifier itself — e.g. neuter
`check_against_trusted`, suppress DOC201/DOC202/DOC203/DOC205/DOC206, or weaken the
`documentation-contract` loader — and still print `OK: no diagnostics`.
Concretely, the current design catches **honest-but-sloppy** relaxation (the common case)
and is **bypassable by an adversarial** candidate (the case the trust boundary is named after).

The only tripwire on analyzer-source tampering today is contractual, not integrity-based:
`documentation.contract.json` maps `crates/*/src/**` to the `architecture-change` requirement
(DOC101: an ADR must be added-or-modified in the same change), and `protected.paths` lists
`crates/*/src/**`. But an attacker who edits `evasion.rs` can satisfy DOC101 in the same commit
with a throwaway ADR (`change_kind_ok` accepts `Added`; `change.rs`), so the loop is self-closing.
There is no binary-integrity check anywhere in the pipeline. This matches the documented limit in
ADR 0002 ("Consequences": Owner approval is enforced by forge controls, which the tool cannot
forge-proof on its own) — the gap is acknowledged, but CI's green check still *looks* like
verification to a casual reader (README "Trust limits" partially mitigates this by stating the limits).

## 3. Pinned trusted-analyzer binary: evaluation

Option under test: build the trusted-pass binary from `main` once, pin its SHA, and run the
`--trusted-contract` comparison with it instead of (or in addition to) the candidate binary.

| Aspect | Effect |
| --- | --- |
| Closes adversarial self-grading | Yes for the contract-diff: candidate code no longer executes during the trusted comparison. |
| Provenance regress | The pin (SHA, artifact location) itself lives somewhere the candidate can influence unless branch protection / forge rules guard it. Without that, the pin just moves the trust anchor. Root of trust remains forge controls (same conclusion as ADR 0002). |
| Version skew (demonstrated risk) | `documentation-contract` uses `#[serde(deny_unknown_fields)]` (`crates/documentation-contract/src/lib.rs:26,51,96,104,110`) and rejects `schemaVersion > 1` (`lib.rs:262`). A trusted binary built from an older `main` **hard-fails** on a candidate contract that legitimately adds a new field, blocking valid evolution. Reverse skew (new trusted binary, old candidate contract) risks missing new relaxation shapes. |
| First introduction | Bootstrapping problem recurses: with no trusted binary yet, introduction still needs Owner review — same rule as the no-base-contract case already in `ci.yml`. Consistent, but must be written down, not assumed. |
| Determinism cost | SHA pinning is only meaningful with reproducible builds; otherwise every toolchain bump invalidates the pin and someone must re-bless it (a new social-engineering target). |

What breaks if candidate and trusted analyzers differ: any field/ID/severity drift between the two
revisions turns the trusted pass fail-closed on legitimate PRs (parse error on unknown fields) or
fail-open on new relaxation shapes the old binary does not compare. The comparison surface
(`check_against_trusted` field list) is itself versioned code, so "same contract, different
verifier" is not a neutral substitution.

## 4. Recommendation (no implementation in this lane)

Do not swap the candidate-built trusted pass for a pinned binary in this lane. The safer shape,
if pursued, is **dual-binary**: the pinned `main`-built binary performs *only* the
trusted-contract diff (small, stable surface), while the candidate binary performs the full
worktree check — plus a documented skew policy (trusted binary must parse the candidate contract
or the job fails with "re-pin required", never with a silent pass). Even then, pin storage and
re-blessing remain forge-control problems, not tool problems.

## 5. Transfer

- Primary: **Issue #3** — its scope explicitly names "malicious trusted-base specification",
  "rename-based ADR protection bypass", and "show_blob fail-soft gaps", i.e. the adversarial corner
  this note belongs to. Propose a follow-up decision record there on analyzer-binary provenance
  (dual-binary vs document-and-accept), including the skew and re-blessing rules above.
- Cross-reference: **Issue #4** (scope includes "Hiding trusted-base fetch failures" — the sibling
  failure mode where the trusted input itself is missing/tampered) and **Issue #8** (which already
  defers "Full trust boundary -> #3").
- No new issue created in this lane, per instructions.
