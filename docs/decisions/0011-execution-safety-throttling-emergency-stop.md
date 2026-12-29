# ADR 0011: Per-target execution safety limits, blackout windows, and emergency stop/resume

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related issues:** #53

## Context

Authorized engagements can run concurrent agents and tools against multiple
targets. Operators need deterministic per-target safety limits, timezone-aware
blackout windows, and an immediate engagement-scoped stop that blocks new task
claims and tool calls while preserving scope, approval gates, and unrelated
engagements. Model output must never override these controls.

## Decision

- Extend `execution_policy` with zero-disabled per-target limits:
  `max_requests_per_second_per_target`,
  `max_requests_per_minute_per_target`, `min_target_interval_ms`,
  `max_concurrent_tool_calls_per_target`,
  `max_concurrent_agent_runs_per_target`, and `blackout_windows`. Each window
  has `start`/`end` (`HH:MM`), an IANA `timezone` (UTC default), and optional
  `days` (`MON`..`SUN`; empty means daily; overnight windows span midnight).
  Shared validation/normalization and blackout evaluation live in
  `apps/engagements/execution_policy.py` so API validation and runtime
  enforcement agree.
- Enforce tool limits centrally in `runtime/tools/executor.py`: reject calls
  when stopped or inside an active blackout before sandbox execution, enforce
  per-target rate/interval limits from durable admitted `ToolInvocation`
  rows, and admit per-target concurrency inside a SQLite `IMMEDIATE`
  transaction using `ToolInvocation.admitted_at` as the lease marker. Blocked
  attempts are audited with `ToolInvocation.Status.BLOCKED`.
- Enforce `max_concurrent_agent_runs_per_target` in the atomic task/resumable
  run claim path using task target M2M and metadata target identifiers.
- Store emergency stop as explicit engagement fields (`execution_stopped_at`,
  `execution_stop_reason`, `execution_stopped_by`) separate from
  `Engagement.status`; stop/resume never mutates scope, policy, or approval
  decisions. Stopping pauses queued/active tasks to `Task.Status.PAUSED`,
  interrupts active runs to `AgentRun.Status.INTERRUPTED` with the stop reason,
  blocks claims/tool calls, and records audit plus durable events. Controlled
  resume clears the stop and idempotently requeues `PAUSED` tasks to `QUEUED`;
  existing approvals are not auto-granted and pre-approved runs still require
  their normal claim path.
- Expose `GET /api/engagements/<slug>/execution/` (limits, active throttling/
  blackout, stop state, active work), plus operator-only
  `POST .../execution/stop/` and `POST .../execution/resume/` endpoints.
  Engagement detail and forms surface limits, blackout windows, throttling,
  and stop/resume controls.
- Stop/resume state transitions use transactions and idempotent repeated
  calls. Late worker completions cannot overwrite stopped/terminal run state.

## Consequences

- Additional migrations add engagement stop fields, `Task.Status.PAUSED`,
  `ToolInvocation.admitted_at`, and audit action choices.
- Rate/concurrency safety uses safe rejection rather than unbounded queuing;
  callers receive deterministic `ToolPolicyViolation` messages and blocked
  audit rows.
- Tests cover policy/blackout validation, parallel-worker rate and concurrency
  enforcement, per-target agent claim gating, stop/resume permissions and
  audit/events, approval gates while stopped, unaffected engagements, and live
  worker interruption without duplicate resumed execution.
