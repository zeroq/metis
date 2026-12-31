# ADR 0017: Shared Endpoint Classification and Surface-Derived Specialist Coverage

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related issues:** #83
- **Related:** ADR 0008 (recon coverage follow-up orchestration), ADR 0015 (assessment coverage), AGENTS.md §4.6/§7.1

## Context

Live end-to-end validation discovered API endpoints under `/rest/...` and page
surface hints (links, forms, JS routes, scripts) that were not materialized as
endpoints or routed to the API specialist. Recon handoff and assessment
coverage used separate classification rules, and follow-up tasks were derived
only from endpoints touched by the latest observation. That left discovered
surfaces without the right specialist coverage and made coverage explanations
inconsistent with the specialists actually scheduled.

## Decision

- Add a single deterministic classifier (`apps.targets.classification`) used by
  endpoint discovery, recon handoff, backfill, and assessment coverage. An
  explicit valid `metadata.endpoint_class` (`web` or `api`) remains
  authoritative; otherwise clear API path prefixes (`/api`, `/rest`,
  `/graphql`, docs/version prefixes), API hostnames, explicit `metadata.api`,
  and API-related technology hints classify as `api`, and everything else is
  `web`. Discovered endpoints persist the derived `endpoint_class` in metadata.
- Materialize bounded, in-scope endpoint records from validated observation
  surface hints (`links`, `forms` with input names retained as parameter names,
  `js_routes`, and `scripts`). Every derived URL is re-checked against the
  engagement scope validator before target/endpoint creation; out-of-scope or
  malformed values are rejected and never create targets, and no input values
  or secrets are stored. Endpoint metadata records the surface source(s) and
  discovering URL, and browser-unsafe schemes are ignored.
- Derive follow-up specialist branches from every discovered endpoint class on
  the affected target(s), not only endpoints named by the latest observation.
  Existing idempotent branch creation, open-task merging, and completed-branch
  delta logic remain in force, including explicit skipped/cancelled semantics.
  Target-only observations still schedule the default web branch so port-first
  recon can proceed before HTTP endpoints are found.
- Extend recon handoff verification to report endpoints whose recorded
  `endpoint_class` is missing or mismatched; inventory repair/backfill rewrites
  classifications idempotently.

## Consequences

- `/rest/...` and other API-style surfaces now route to `api-testing-agent`
  while web pages/assets route to `web-testing-agent`, and assessment coverage
  category/endpoint blockers use the same classification.
- Surface-derived endpoints expand the durable attack-surface inventory without
  bypassing scope; bounded limits prevent unbounded fan-out from large pages.
- Existing endpoints without `endpoint_class` keep working and acquire the
  derived value on the next discovery, backfill, or repair pass.
