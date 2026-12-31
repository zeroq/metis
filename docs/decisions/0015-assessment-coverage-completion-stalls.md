# ADR 0015: Assessment Coverage, Deterministic Completion, and Stall Escalation

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related issues:** #50
- **Related:** ADR 0008 (recon coverage), AGENTS.md §1.5/§4.6/§7.2

## Context

The autonomous orchestrator reacts to durable observations, finding events, and
approval decisions, but recon coverage alone could not answer whether the
whole assessment was complete or why an engagement had stopped making progress.
Healthy waits on human gates needed to be distinguished from dead approvals,
failed dependencies, abandoned branches, and silent no-progress windows.
Marking an engagement complete without durable evidence of coverage would be
unsafe, while silently stalling would leave authorized work unfinished.

## Decision

- Add a validated `Engagement.completion_policy` JSON object, stored in the Git
  engagement document. It configures required categories (`recon`, `web`, `api`,
  `validation`, `poc`), scope-unit and target processing, endpoint test
  completion or explicit skip rationale, candidate finding resolution, PoC
  settlement, pending-gate blocking, optional auto-completion, and stall
  thresholds (`stall_no_progress_seconds`, `max_failed_attempts`).
- Persist one `AssessmentCoverage` snapshot per engagement (`OneToOneField`).
  Snapshots are derived deterministically from durable scope rules, recon
  candidates/coverage, targets, endpoints, tasks, findings, challenges, agent
  questions/evidence requests, and pending approvals. They report endpoint
  classes and auth contexts, required category state, confirmed/unresolved
  findings, PoC state, unresolved evidence/questions, pending gates, and
  explicit blocking reasons.
- Extend deterministic orchestration completion: an ACTIVE engagement is only
  marked `COMPLETED` when the policy criteria are satisfied (and auto-complete
  is enabled). Manual engagement completion is rejected with the same blocking
  reasons. Completion, coverage changes, and stall escalations write idempotent
  `OrchestrationDecision` rows plus durable audit entries and outbox events.
  Automatic completion writes the normal Git engagement document as the system
  actor and never expands scope.
- Detect stalls deterministically: terminally failed/exhausted tasks, waiting
  tasks with dead approvals or failed/cancelled dependencies, abandoned tasks
  or recon branches without explicit skip rationale, and no-progress windows
  while unresolved work remains. Healthy waits on pending approvals are not
  treated as stalls. Escalate affected branches as branch-scoped
  `HUMAN_ATTENTION` requests with stable signatures; unrelated branches keep
  running and repeated sweeps do not fan out duplicate requests.
- Expose the current explanation through
  `GET /api/engagements/<slug>/assessment/coverage/` (plus the `/coverage/`
  alias) and an engagement-detail coverage panel showing remaining work,
  category state, unresolved evidence/questions, pending gates, and unresolved
  endpoints.

## Consequences

- Coverage and completion state are auditable and reproducible from operational
  state; snapshots are cache/explanation artifacts and can be recomputed after
  worker or service restarts.
- Existing `ReconCoverage` remains the detailed recon branch ledger; assessment
  coverage aggregates it with the rest of the engagement rather than replacing
  it.
- Operators see exactly what remains before an engagement can complete, and
  genuinely blocked branches surface as explicit attention requests instead of
  silent termination.
