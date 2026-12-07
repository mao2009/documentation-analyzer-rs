---
id: 0003
status: accepted
date: 2026-12-07
---

# 0003 Deterministic Analysis

## Context

AI agents consume diagnostics mechanically. Nondeterministic output (ordering,
timestamps, network-dependent link checks) breaks reproducibility and caching.

## Decision

All diagnostics are sorted by (rule ID, path, line) before output. External URLs
are never fetched by default. Severity defaults to Error; warnings exist only
where the contract explicitly allows latitude. Unresolvable state (missing
base, unreadable files, oversized inputs) is an error, never a silent pass.

## Alternatives

- **Live link checking by default**: rejected; network flakiness becomes verdict flakiness.

## Consequences

Same input always yields byte-identical JSON. Reproducible CI gates and stable
agent loops.
