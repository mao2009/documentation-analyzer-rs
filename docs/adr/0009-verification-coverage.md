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
    "trustedContract": {"source": "caller-supplied", "correspondence": "not-verified", "path": "trusted.json"}
  },
  "diagnostics": []
}
```

`state` is `executed | skipped | not-applicable | error`; `result` is
`pass | fail | not-evaluated`. A check that did not execute can never carry
`pass`. `outcome` is `pass` only for a complete verification: the base was
requested and resolved, the contract exists at that base, and every check
needed for that claim -- worktree, base-diff, and trusted-contract -- executed
and passed, with no required check skipped, not-applicable, errored, or
failed. A missing check is not a pass. `worktree-only` when the worktree
passed but those wider conditions did not hold; `fail` when an executed check
failed or diagnostics fail the gate (a base-diff git failure keeps its reason
but is `fail`, matching DOC102 and exit 1); `error` only on exit-2 paths (the
envelope is still emitted, including for an unloadable candidate contract).

`base.contractAtBase` is derived only from the actual base query: one
read-only `git cat-file -e <sha>:<contract path>` query, where the contract
path is the `--contract` argument (not a hardcoded default). It is
`present | absent | unreadable | not-checked` (`not-checked` when no base was
requested or it could not be resolved; a git failure is `unreadable`, never
`absent`). The `invalid` variant is reserved and not produced by this query.
A trusted-file load failure is independent: it is reported on the
trusted-contract check as `error` / `base-contract-invalid` and never changes
`contractAtBase`. Trusted-contract provenance is always reported as
`caller-supplied` with `correspondence: not-verified`: `--trusted-contract` is
a caller-supplied path, and this tool compares the candidate against that
file without reading the contract at `--base` to confirm they are the same.
The report therefore never claims the trusted file corresponds to the base
contract; verifying that correspondence (and hardening base resolution) is
issue #3. A passing trusted-contract check means only "the candidate is not
more permissive than the file that was supplied", not "the supplied file is
the base contract".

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
- `contractAtBase` is presence-only: it says whether the `--contract` file
exists at the base, not whether it is valid. A trusted-file load failure is
reported separately as trusted-contract `base-contract-invalid` and cannot
rewrite the base facts.
- First introduction (contract absent at base) is explicit:
  trusted-contract is `not-applicable` with reason `contract-first-introduced`
  and the outcome is `worktree-only`.
- `correspondence: not-verified` is a truthful limit, not a guarantee: CI must
  still derive `--trusted-contract` from the same base it passes as `--base`.
  Issue #3 owns verifying that correspondence.
