---
id: 0005
status: proposed
date: 2026-12-07
---

# 0005 R1.1 Trust-Boundary Completion

## Context

Independent review (R1.1) found trusted-contract comparison gaps: empty diffs
skipped comparison entirely, and CI enforced only the candidate contract
against the candidate tree, which cannot detect contract relaxation.

## Decision

Compare candidate vs trusted contracts whenever `--trusted-contract` is
given, regardless of diff emptiness (empty means worktree == base, not
candidate == trusted). CI merge gating extracts the base-revision contract
via `git show <base>:documentation.contract.json` and enforces the diff;
first introduction (no base contract) requires Owner review instead.

## Alternatives

Leaving comparison diff-gated was rejected: a clean tree would silently pass
a relaxed candidate whenever no files changed.

## Consequences

Worktree-only passes are explicitly not approval (README documents the
limits). Field-by-field DOC202 coverage from R1 plus R1.1 additions
(paths, order, require swaps, transitions, allowlist removal).
