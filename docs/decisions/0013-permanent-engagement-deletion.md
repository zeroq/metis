# ADR 0013: Permanent Engagement Deletion

- **Status:** Accepted
- **Date:** 2026-12-30
- **Related:** ADR 0002, ADR 0006, AGENTS.md §3.1/§6.2/§7.3/§8

## Context

`DELETE /api/engagements/<slug>/` is a soft archive: it changes status to
`ARCHIVED`, writes a Git commit, and preserves findings, evidence, and history.
Operators also need to permanently remove an engagement and all of its
engagement-scoped data, evidence binaries, and versioned workspace when an
assessment is no longer needed.

## Decision

- Keep `DELETE /api/engagements/<slug>/` as the soft archive operation.
- Add `DELETE /api/engagements/<slug>/permanent-delete/` requiring a JSON body
  with `confirmation_slug` exactly matching the engagement slug.
- Restrict permanent deletion to staff, the engagement creator, or a user with
  the `LEAD` membership role via a dedicated `DELETE_ENGAGEMENT` capability.
- Refuse permanent deletion with `409 Conflict` and structured blocker counts
  while the engagement has active/queued/paused tasks, active agent runs,
  pending approvals, running tool invocations, or active evidence legal holds.
- Remove the engagement directory through `GitStoreService` as a normal commit
  (history is not rewritten), remove evidence files under the engagement's
  storage prefix, then delete the engagement row so all cascading operational
  records are removed in one transaction.
- Retain one sanitized `EngagementDeletionAudit` row (actor snapshot, engagement
  ID/slug, aggregate deleted counts, Git commit hash, correlation ID, timestamp)
  with no foreign key to the deleted engagement, and emit a structured server
  log line. No evidence contents or secrets are stored in the audit record.

## Consequences

- Engagement-scoped audit events and report artifacts are deleted with the
  engagement; the global deletion audit and server logs remain attributable.
- Git history may still contain earlier versions of deleted artifacts.
- External side effects (Git and evidence storage removal) happen before the
  database transaction so ordinary failures leave records intact for retry;
  partial storage failures may require operator cleanup.
