---
id: 0004
status: proposed
date: 2026-12-07
---

# 0004 ArchitectureAnalyzer Alignment

## Context

ArchitectureAnalyzer (C#, Roslyn) already defines a contract-driven enforcement
philosophy: contract as SSOT, stable diagnostic IDs, fail-closed behavior,
baseline ratchet, exact-match exceptions.

## Decision

Align where the domains overlap and diverge where they must: adopt stable
`DOC###` IDs with never-reuse policy, fail-closed analysis, and exact-match
exceptions; write our own `documentation.contract.schema.json` since upstream
validates in code without publishing a schema. No code or design is copied
without attribution; license is MIT in both projects.

## Alternatives

- **Full diagnostic parity (AARC-compatible IDs)**: rejected; different domains would confuse consumers.

## Consequences

Independent evolution with shared principles. Future cross-tool traceability
(code ↔ docs) stays possible without coupling the implementations.
