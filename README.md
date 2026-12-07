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

Stable IDs, deterministic order (rule, path, line):

| ID | Meaning |
|----|---------|
| DOC002 | Missing/duplicate required section |
| DOC003 | Empty section |
| DOC004 | Filename violation |
| DOC006 | Missing required metadata |
| DOC007 | Invalid metadata value |
| DOC008 | Duplicate document id |
| DOC009 | Broken reference/link |
| DOC010 | Unclassified document |
| DOC011 | Banned placeholder |
| DOC012 | Section order violation |
| DOC101 | Missing required document creation (diff-triggered) |
| DOC102 | Missing required update / unresolvable git base |
| DOC106 | Unknown successor / successor cycle |
| DOC201 | Contract documentType removed |
| DOC202 | Contract relaxation |
| DOC205 | Exception list growth |
| DOC206 | Protected path modified (re-verify with trusted contract) |
| DOC301 | (reserved) traceability |
| DOC401 | Over-documentation / size guard |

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

## License

MIT. See [LICENSE](LICENSE).
