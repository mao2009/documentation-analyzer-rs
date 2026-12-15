# AGENTS.md

This repository is governed by `documentation.contract.json` (Single Source of Truth).
Human and AI contributors must follow the agent workflow below.

## Agent workflow

1. Read `documentation.contract.json` and `schemas/documentation.contract.schema.json`.
2. Change code and docs.
3. Run:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `./target/debug/documentation-analyzer validate-contract --root .`
   - `./target/debug/documentation-analyzer check --root . --contract documentation.contract.json --format text`
4. Fix all `error` diagnostics. Do NOT relax the contract to pass.
5. Re-run until clean, then open a PR (never push to `main` directly, never use `--force`).

## Rules

- Stable Rust only; standard naming conventions apply.
- No LLM/API/network dependency in the tool itself.
- Markdown parsing must use pulldown-cmark events, never bare regex for structure.
- Code blocks and HTML comments never count as document structure.
- Analysis failures are errors (fail-closed), never silent passes.
- Candidate-branch contracts are untrusted; CI verifies against the base revision.
- Keep crates to 3 (`documentation-contract`, `documentation-analyzer`, `documentation-analyzer-cli`).
- Unclassified markdown outside `docs/` and the top-level READMEs is out of
  scope by design (DOC010); add a `documentType` if a new docs area needs
  enforcement.
- Write new ADRs for significant design decisions under `docs/adr/` (status `proposed` by default).
- Do not modify related repositories (`ArchitectureAnalyzer`, `architecture-analyzer-rs`).

## Diagnostics

Stable IDs `DOC001`..`DOC401`. Explain with:
`documentation-analyzer explain <ID>`.

## GitHub management settings (Owner approval required for changes)

- Do not add or change branch protection, rulesets, required approving
  review counts, or required CI without explicit Owner approval.
- Personal OSS development does not require approvals by a different
  human reviewer as a GitHub check. Independent read-only reviewer
  agents and Owner merge approval are the enforcement path.
- Never register an AI independent review as a GitHub approving review.
- Do not confuse CI success with Owner approval.
- Merge the Owner-approved HEAD pinned by SHA; do not re-request
  approval for the same HEAD.
