# ADR 0018: Canonical Endpoint Authentication Context

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related issues:** #86
- **Related:** ADR 0008 (recon coverage follow-up orchestration), ADR 0017 (endpoint classification and surface coverage), AGENTS.md §7.1

## Context

Endpoint identity is derived from method, scheme, host, port, path, auth
context, parameter shape, and behavior. Live validation (`juice-shop-live`)
showed the same unauthenticated URL persisted twice when one discovery path
passed `auth_context="anonymous"` and observation materialization passed an
empty auth context. Because the raw normalized auth string was hashed into
`normalized_key`, that created duplicate endpoints, duplicate specialist
coverage branches, and redundant follow-up tasks for the same surface.

## Decision

- Canonicalize blank/unauthenticated auth aliases to the single persistent
  value `"anonymous"`. Recognized aliases are empty/blank, `anonymous`,
  `unauthenticated`, `anon`, `none`, and `unknown` (case-insensitive and
  whitespace-trimmed). Distinct authenticated contexts such as
  `authenticated:operator` remain separate endpoint variants per AGENTS.md
  §7.1.
- Hash the canonical auth context into endpoint identity. Existing endpoints
  with legacy normalized keys are found through alias-aware lookup and are
  upgraded to the canonical key/auth value on reuse. A data migration
  canonicalizes existing endpoint rows, merges pre-existing duplicates while
  preserving linked tasks, findings, traffic, evidence, and recon coverage
  references, and records provenance unions.
- Canonicalize follow-up coverage auth variants using the same alias rules,
  preserving generic target-only branches when both scheme and auth are
  omitted. A data migration canonicalizes/merges legacy duplicate follow-up
  branches.
- Coverage display and grouping use the same canonical normalization, so
  assessment coverage reports one `anonymous` auth context instead of separate
  blank and explicit-anonymous buckets.

## Consequences

- Observation materialization and direct agent discovery reuse one endpoint and
  one specialist coverage branch per unauthenticated URL.
- Authenticated endpoint variants still produce distinct endpoint rows, tasks,
  and coverage branches.
- Existing databases are upgraded in place without losing links from findings,
  evidence, traffic, tasks, or coverage JSON references.
