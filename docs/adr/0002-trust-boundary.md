---
id: 0002
status: accepted
date: 2026-12-07
---

# 0002 Trust Boundary

## Context

A candidate branch can weaken its own verification rules (relax the contract,
add exceptions, modify the baseline) and then pass its own checks.

## Decision

CI must verify the candidate tree with the contract loaded from the trusted
base revision (`--trusted-contract <base:contract>`). Candidate-only runs
without a trusted contract may report local findings but must never claim
evasion-safety. Relaxations (removed sections, widened statuses, disabled
uniqueness, exception growth) are `DOC202`/`DOC205` errors.

## Alternatives

- **Trust candidate contract**: rejected; self-grading.
- **Block all contract edits**: rejected; legitimate evolution needs Owner-approved changes.

## Consequences

`check --base` compares candidate vs trusted contracts and flags relaxations.
Owner approval remains enforced by forge controls (reviews, rulesets), which the
tool cannot forge-proof on its own; this limitation is documented.
