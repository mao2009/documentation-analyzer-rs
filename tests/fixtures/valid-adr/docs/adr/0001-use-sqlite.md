---
id: 0001
status: proposed
date: 2026-12-07
---

# 0001 Use SQLite

## Context

We need a storage backend for the prototype.

## Decision

Use SQLite for local development and tests.

## Alternatives

Postgres was considered but adds operational overhead for the prototype.

## Consequences

Simple setup; migration path to Postgres stays open via the repository trait.
