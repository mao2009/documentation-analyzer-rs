---
id: 0002
status: accepted
date: 2026-12-07
---

# 0002 API Style

## Context

Clients need a stable interface. See [sqlite decision](0001-use-sqlite.md).

## Decision

Expose a REST interface with versioned paths.

## Alternatives

GraphQL was deferred until client demand exists.

## Consequences

Predictable versioning; see the [API spec](../api/overview.md#versioning).

[API spec]: ../api/overview.md#versioning
