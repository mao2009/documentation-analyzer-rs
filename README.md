# DocumentationAnalyzer

**Documentation as Code for human and AI developers.**
Contract-driven documentation enforcement: if a change violates the documentation
contract, it cannot be merged.

`documentation-analyzer` is a deterministic static analysis tool written in
Stable Rust. It reads `documentation.contract.json` (the Single Source of Truth)
from a repository and enforces documentation structure, metadata, ADR lifecycle,
git-diff creation/update obligations, and anti-evasion protections as quality
gates. No LLM, no external API, no network required. Linux, Windows, and macOS
are supported.

This project is the documentation-side counterpart of
[ArchitectureAnalyzer](https://github.com/mao2009/ArchitectureAnalyzer)
(contract-driven compile-time architecture enforcement for C#) and its
work-in-progress Rust port
[architecture-analyzer-rs](https://github.com/mao2009/architecture-analyzer-rs).
Diagnostic philosophy (stable IDs, fail-closed analysis, baseline ratchet) is
aligned where applicable; this tool has no dependency on either project.

## Status

R1 (initial development). Implemented: contract model + JSON Schema, Markdown
analysis (pulldown-cmark, code-block aware), structure/metadata/filename rules,
ADR basic validation, git-diff creation/update obligations, trusted-contract
relaxation detection, JSON diagnostics, CLI.

Planned (P2): SARIF output, MCP server, deeper ArchitectureAnalyzer integration,
semantic duplicate detection, AsciiDoc support.

## Installation

```sh
cargo install --path crates/documentation-analyzer-cli
# binary: documentation-analyzer
```

## Quick start

```sh
# 1. Create a starter contract
documentation-analyzer init --root .

# 2. Check the working tree
documentation-analyzer check --root . --contract documentation.contract.json

# 3. Check a change against its base (fail-closed when base is missing)
documentation-analyzer check --root . --base origin/main --format json

# 4. Validate the contract itself
documentation-analyzer validate-contract --root .

# 5. Scaffold a new ADR from the contract
documentation-analyzer new --root . adr docs/adr/0001-my-decision.md

# 6. Explain a diagnostic
documentation-analyzer explain DOC002
```

Exit codes: `0` pass, `1` rule violations, `2` config/analysis/execution error.
Warnings are advisory; errors fail. Evasion and protection findings
(DOC102-whitespace/DOC206, DOC010, DOC103–DOC108) are errors by default.
Run with `--strict` to also fail on remaining warnings.

CI notes: use `fetch-depth: 0` so `--base` diffs and DOC103/DOC104 history
checks see full history; shallow clones turn missing history into fail-closed
DOC102 errors.

## Verification coverage

`--format json-report` is opt-in and prints a versioned envelope describing
what was actually verified: the `worktree`, `base-diff`, and
`trusted-contract` checks with `state`/`result`/`reason`, the resolved base
SHA and whether the `--contract` file exists there, and the trusted-contract
source (`caller-supplied`) plus `correspondence: not-verified` -- the tool
compares the candidate against the file you pass and does NOT verify it is the
contract at `--base` (base hardening is issue #3). `outcome` is `pass` only
for a complete verification: base requested and resolved, contract present at
that base, and worktree, base-diff, and trusted-contract all executed and
passed with no required check skipped, not-applicable, errored, or failed;
`worktree-only` when the worktree passed but those wider conditions did not
hold; `fail` on violations (a base-diff git failure keeps its reason but is
`fail`, matching DOC102/exit 1); `error` only on exit-2 paths (the envelope is
still printed, including for an unloadable candidate contract).
`--format text` and `--format json` are unchanged.

## Contract example

```json
{
  "schemaVersion": 1,
  "documentTypes": [
    {
      "name": "adr",
      "paths": ["docs/adr/*.md"],
      "filenamePattern": "^[0-9]{4}-[a-z0-9-]+\\.md$",
      "requiredMetadata": ["id", "status", "date"],
      "requiredSections": ["Context", "Decision", "Alternatives", "Consequences"],
      "allowedStatuses": ["proposed", "accepted", "rejected", "deprecated", "superseded"],
      "uniqueIds": true,
      "allowEmptySections": false
    }
  ]
}
```

See [`schemas/documentation.contract.schema.json`](schemas/documentation.contract.schema.json)
and [`documentation.contract.json`](documentation.contract.json) (this repo's own contract).

## Diagnostics

Stable IDs, deterministic order (rule, path, line). Marks: ✅ enforced, 🔶 planned/reserved.

| ID | Status | Meaning |
|----|--------|---------|
| DOC001 | 🔶 planned | Required document list (reserved for a future `requiredDocuments` field) |
| DOC002 | ✅ | Missing/duplicate/unpermitted required section |
| DOC003 | ✅ | Empty section |
| DOC004 | ✅ | Filename violation |
| DOC005 | 🔶 planned | Placement violation (beyond `paths` classification) |
| DOC006 | ✅ | Missing/unfilled required metadata (incl. `-` template marker, refused front matter) |
| DOC007 | ✅ | Invalid metadata value (incl. duplicate front-matter keys) |
| DOC008 | ✅ | Duplicate document id, filename/id mismatch, `idPattern` violation |
| DOC009 | ✅ | Broken reference/link (local only; external URLs never fetched) |
| DOC010 | ✅ error | Unclassified document under `docs/` or top-level README |
| DOC011 | ✅ | Banned placeholder (`bannedPlaceholders: []` disables; fenced + inline code exempt) |
| DOC012 | ✅ | Section order violation |
| DOC101 | ✅ | Missing required document creation (diff-triggered) |
| DOC102 | ✅ error | Missing required update, unresolvable git base, or whitespace-only satisfying edit |
| DOC103 | ✅ | Accepted ADR body modified (enforced on `--base`/`--head` diffs; metadata-only edits allowed) |
| DOC104 | ✅ | Invalid status transition (enforced on diffs; types without `statusTransitions` allow any) |
| DOC105 | ✅ | Superseded ADR without existing successor |
| DOC106 | ✅ | Unknown successor / successor cycle |
| DOC107 | ✅ | Link to deprecated/superseded/rejected ADR |
| DOC108 | ✅ | Classified document deleted in diff |
| DOC201 | ✅ | Contract `documentType` removed (trusted-contract diff) |
| DOC202 | ✅ | Contract relaxation (trusted-contract diff) |
| DOC203 | ✅ | New `exclude` pattern (trusted-contract diff) |
| DOC204 | 🔶 planned | Baseline protection (reserved; unexpected baseline edits surface as DOC102/DOC206 today) |
| DOC205 | ✅ | Unapproved exception (trusted-contract diff; replacement counts, not just growth) |
| DOC206 | ✅ error | Protected path modified without trusted-contract verification |
| DOC301 | 🔶 partial | Link/anchor integrity enforced; required-reference relations planned |
| DOC302 | ✅ | Value mismatch between doc claim and structured source (`valueAssertions`) or canonical/transcription table values (`tableComparisons`); with `compare: at-least`, a transcription state weaker than the canonical state |
| DOC303 | ✅ enforced-when-enabled | Orphan document unreachable from `freshness.orphanDocuments` entry points |
| DOC304 | ✅ | Markdown table violation: missing/ambiguous target, duplicate/missing column, empty required cell, duplicate key, pattern/enum mismatch, unranked `stateRank` state, actual date before planned date (`markdownTables`) |
| DOC305 | ✅ | ID traceability violation: empty/duplicate definition, undefined reference, missing required reference (`idTraceability`) |
| DOC401 | ✅ | Over-documentation / size guard |

## Ordered states and planned/actual dates

A table column can declare an ordered vocabulary with
`columns.<name>.stateRank` (weakest first, strongest last). A comparison can
then use `compare: { "<canonical column>": "at-least" }` so a transcription
state must be at least as strong as the canonical state: `READ_COMPLETE` never
satisfies a `VERIFIED` claim, while `VERIFIED` satisfies a `READ_COMPLETE`
claim. Both sides of an `at-least` mapping must use the identical rank list;
ranks are positions, so a different vocabulary is rejected rather than
compared. The default stays `exact`. A table can also declare
`plannedColumn`/`actualColumn` (ISO `YYYY-MM-DD`); when both cells parse, the
actual date must not precede the planned date. Non-ISO values are skipped, not
guessed. See ADR 0012.

## AI agent workflow

1. Read `documentation.contract.json`.
2. Change code and docs.
3. Run `documentation-analyzer check --base <base>`.
4. Fix diagnostics (never relax the contract to pass).
5. Re-run, then open a PR.

## Security model

Read-only git access (`git` CLI via argument vector, no shell). Symlinks never
followed. `..` and absolute patterns rejected. Files over 2 MiB are refused.
Candidate-branch contracts are never trusted in CI: pass `--trusted-contract`
loaded from the merge base. See `docs/adr/` for trust-boundary decisions.

Trust limits (enforced, not just documented):

- A worktree-only pass (`check` without `--base`/`--trusted-contract`)
enforces the candidate contract against the candidate tree and cannot
detect contract relaxation. Merge gating MUST run
`check --base <merge-base> --trusted-contract <contract from git show <base>:documentation.contract.json>`.
- An empty `--base` diff does NOT skip trusted-contract comparison: empty
means worktree == base, not candidate == trusted. Always derive
`--trusted-contract` from the same base passed as `--base`.
- Any added `documentType` is DOC202 under trusted comparison: first-match
classification means a new type can re-route files or swallow DOC010.
Contract changes (including additions) require Owner approval.

## Support this project

If you find this project useful, you can optionally support its maintenance via [GitHub Sponsors](https://github.com/sponsors/mao2009).

Sponsoring is entirely optional and changes nothing about the license (MIT), the feature set, or support: there are no paid features, no sponsor-only functionality, and no SLA or guaranteed response times.

## License

MIT. See [LICENSE](LICENSE).
