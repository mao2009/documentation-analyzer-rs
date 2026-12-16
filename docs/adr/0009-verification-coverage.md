---
id: 0009
status: proposed
date: 2026-12-16
---

# 0009 Verification Coverage Report

## Context

`check` already knows much more than it prints. `AnalysisResult` carries
documents, git changes, and diagnostics, but `--format json` serializes only
the diagnostics array, and `--format text` prints `OK: no diagnostics` even
when only the worktree was verified. Consumers therefore cannot tell a
genuine full pass from a worktree-only run, a skipped trusted-contract check,
or a base diff that failed closed. Issue #16 asks for that coverage to be
visible without changing the existing output or exit codes.

## Decision

Add an opt-in `--format json-report` that emits a versioned envelope:

```json
{
  "schemaVersion": 1,
  "verification": {
    "outcome": "pass | worktree-only | fail | error",
    "checks": [
      {"id": "worktree", "required": true, "state": "executed", "result": "pass", "reason": null},
      {"id": "base-diff", "required": true, "state": "executed", "result": "pass", "reason": null},
      {"id": "trusted-contract", "required": true, "state": "executed", "result": "pass", "reason": null}
    ],
    "base": {"requested": true, "resolvedSha": "<sha>", "contractAtBase": "present"},
    "trustedContract": {"source": "caller-supplied", "path": "trusted.json"}
  },
  "diagnostics": []
}
```

`state` is `executed | skipped | not-applicable | error`; `result` is
`pass | fail | not-evaluated`. A check that did not execute can never carry
`pass`. `outcome` is `pass` only when trusted-contract verification executed
and passed; `worktree-only` when the worktree passed but wider verification
did not run; `fail` when an executed check failed or diagnostics fail the
gate; `error` on exit-2 paths (the envelope is still emitted).

`base.contractAtBase` is derived with one read-only
`git cat-file -e <sha>:documentation.contract.json` query and is
`present | absent | unreadable | invalid | not-checked`. Trusted-contract
provenance is always reported as `caller-supplied`; the report never claims
it was read from the base revision.

The legacy `text` and `json` formats and every exit code stay unchanged.

## Alternatives

- Print coverage to stderr in text mode: not machine-readable and would
  change existing log consumers.
- Replace `--format json` with the envelope: breaking for existing scripts.
- Always emit the envelope: larger output for every caller and changes the
  documented default.
- Add `--require-trusted-base` in the same change: a policy flag, not a
  reporting concern; deferred so this change stays additive.

## Consequences

- CI can assert that trusted-contract verification actually ran instead of
  inferring it from shell text.
- `--format json-report` is a second JSON shape to keep stable; it is
  versioned by `schemaVersion`.
- `contractAtBase` is presence-only: it says whether the base contract file
  exists, not whether it is valid. An invalid base contract still surfaces
  through the trusted-contract load path as `base-contract-invalid`.
- First introduction (contract absent at base) is explicit:
  trusted-contract is `not-applicable` with reason `contract-first-introduced`
  and the outcome is `worktree-only`.
