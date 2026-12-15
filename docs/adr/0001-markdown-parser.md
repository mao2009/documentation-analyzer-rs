---
id: 0001
status: accepted
date: 2026-12-07
---

# 0001 Markdown Parser Selection

## Context

DocumentationAnalyzer must parse Markdown structure (headings, sections, links)
without mistaking fenced code blocks or HTML comments for document structure.

## Decision

Use `pulldown-cmark` event streams for all structural parsing. Bare regular
expressions are never the primary mechanism for headings, sections, or links.

## Alternatives

- **comrak**: full AST with built-in front matter, but heavier dependencies
  (syntect) and larger surface for nondeterminism.
- **Regex-only parsing**: rejected; cannot reliably exclude code blocks.

## Consequences

Fast, minimal, deterministic parsing. Front matter is split manually and parsed
with `serde_yaml`. GFM extensions are enabled explicitly via pulldown-cmark
options.
