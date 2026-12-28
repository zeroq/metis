# ADR 0008: Durable recon coverage and normalized follow-up orchestration

- **Status:** Accepted
- **Date:** 2026-12-28
- **Related issues:** #59

## Context

Autonomous recon materializes observations into targets/endpoints and enqueues
specialist web/API follow-up tasks. Existing follow-up dedupe was keyed by
target and specialist role and merged into an existing task even when that task
had already completed, so newly discovered endpoints could be silently skipped
and repeated sweeps had no durable coverage view. Tool failures inside an
otherwise completed agent run also had no recon-specific bounded retry or
explicit escalation path.

## Decision

- Add a durable `ReconCoverage` row per approved scope candidate (`SCOPE`) and
  per normalized follow-up branch (`FOLLOW_UP`), uniquely keyed by
  `(engagement, branch_key)`.
- Follow-up branch keys normalize engagement, target, specialist role, scheme,
  and auth-context variant. Coverage rows retain observed URLs/endpoints/ports,
  delivered endpoint/port deltas, provenance event/evidence references, skipped
  reasons, retry counts, metadata, and linked attention requests.
- Repeated observations merge into open follow-up tasks and record merge/reuse/
  skip decisions. Once a branch task is terminal, only missing endpoint/port
  deltas create incremental tasks with idempotency keys derived from the branch
  and delta digest.
- Recon coverage sync reconciles task/run state idempotently: `RETRYING` for
  bounded retries, `PARTIAL` for mixed tool outcomes, `BLOCKED` for approval or
  scope/policy gates, `FAILED` after exhausted attempts, and `COVERED` only for
  completed work. Completed recon tasks whose tool calls all failed/time out are
  requeued within the task's `max_retries` budget before escalation.
- Blocked, failed, or partial branches create or link an action-bound
  `HUMAN_ATTENTION` approval request; escalations and transitions emit durable
  audit entries and events. `recon_is_complete()` is true only when no coverage
  branch remains pending, active, blocked, partial, or failed.
- Expose a read-only engagement-scoped coverage summary at
  `GET /api/engagements/<slug>/recon/coverage/`.

## Consequences

- SQLite remains the source of truth for coverage state; SQLite `IMMEDIATE`
  transactions, unique constraints, idempotent task creation, and idempotent
  orchestration decision keys keep concurrent kickoff/sweeps from duplicating
  tasks.
- Recon completion is conservative: blocked or unresolved candidates keep the
  engagement incomplete and visibly escalated until a human resolves them.
- No provider-specific or tool-specific workflow logic is added outside the
  existing runtime policy and approval boundaries.
