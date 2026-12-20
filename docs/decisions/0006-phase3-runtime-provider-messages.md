# 0006: Phase 3 agent runtime, provider adapters, and structured messages

- **Status:** Accepted and implemented in Phase 3
- **Date:** 2026-12-20
- **Related issues:** #13, #14, #15 follow-up, #16, #17

## Context

Phase 2 added durable tasks, events/outbox, Channels notifications, and the
initial `python -m runtime` heartbeat loop. Phase 3 requires a separate worker
process that safely claims and executes queued tasks through a
provider-neutral model interface, persists run provenance, handles
concurrency/cancellation/timeouts/retries/restarts, and records structured
agent-to-agent/human messages.

## Decision

### Durable runs and task ownership

- Add `apps.agents.AgentRun` for each attempt to execute a task attempt:
  agent/prompt version and commit provenance, provider/model, status, worker
  ID, attempt number, correlation ID, lease expiry, metadata, output, token
  usage, timestamps, and error.
- Extend `Task` with `timeout_seconds`, `max_retries`, `attempt_count`,
  `claimed_by`, `claimed_at`, `lease_expires_at`, and `last_heartbeat_at`.
- Claiming uses an atomic transaction plus a conditional `QUEUED -> CLAIMED`
  update and a unique `(task, attempt_number)` constraint on `AgentRun`.
  Dependencies must be `COMPLETED`, engagements must be `ACTIVE`, and
  per-engagement/per-worker limits are enforced in the claiming service.
- SQLite lock errors during claims are retried with bounded backoff.
- Expired leases cause the run to be recorded as `INTERRUPTED`; the task is
  requeued while retry budget remains, otherwise marked `FAILED`. On graceful
  shutdown the worker stops claiming, lets active runs notice the shutdown
  event, and records interruption.

### Worker execution

- `runtime.worker.Worker` runs a bounded `ThreadPoolExecutor`, writes the
  heartbeat on each cycle, recovers stale leases, renews active leases, and
  claims tasks up to both worker and per-engagement concurrency limits.
- `runtime.orchestration.runner.execute_agent_run` loads validated agent and
  skill definitions from Git via `CatalogRegistry`, builds a trustee/system
  prompt separate from delimited untrusted task context, records full
  provenance/configuration metadata (without secrets), persists a structured
  progress message, and invokes the provider with cancellation polling and a
  task timeout.
- Provider calls run in a daemon thread wrapper so cancellation/shutdown can
  stop waiting without letting a late result update the database. Failures are
  bounded by `Task.max_retries`; successful/failed/timed-out/cancelled/
  interrupted outcomes emit audit records and outbox events.

### Provider contract

- `runtime.providers.base` defines provider/model IDs, typed system/user/
  assistant/tool messages, tool definitions/calls, structured output,
  streaming chunks, usage, capabilities, and typed configuration/timeout/rate
  limit/response errors.
- `OpenAICompatibleProvider` is the first real adapter (stdlib `urllib` only),
  with chat completions, tool calling, JSON-schema structured output, SSE
  streaming, usage parsing, timeouts, and bounded retries for 429/5xx with
  `Retry-After`. Transport/sleep are injectable for tests.
- Secrets are resolved only by name from environment variables or a
  registered secret manager; secret values are never persisted or logged.
  OpenAPI-compatible provider settings are environment-driven.
- Shared contract tests run every adapter through the same expectations using
  mocked transports/test adapters.

### Structured collaboration messages

- Add `apps.agents.AgentMessage` with all required message types
  (`OBSERVATION`, `QUESTION`, `EVIDENCE_REQUEST`, `TASK_ASSIGNMENT`,
  `TASK_STATUS`, `FINDING_CREATED`, `FINDING_UPDATED`, `CHALLENGE`,
  `VALIDATION_RESULT`, `DECISION`, `APPROVAL_REQUEST`, `APPROVAL_RESULT`).
- Persist schema-versioned, sanitized payloads with engagement, sender/actor,
  recipient, task/finding/agent-run references, and correlation ID. Validate
  the envelope and type-specific required fields against
  `schemas/agent-message.schema.json` with JSON Schema Draft 2020-12.
- Recording a message persists an `agent.message` outbox event in the same
  transaction. Expose a read-only engagement-scoped `/messages/` API
  (filterable by `message_type` and `task`).
- Add catalog agent definitions/skills for the remaining Phase 3 roles so all
  roles are data-driven and validated.

## Consequences and current limitations

- Agent-proposed tool calls are captured in run output metadata but are not
  automatically executed in the agent loop yet; controlled tool execution,
  approval gates, and multi-step tool loops remain Phase 4 work.
- Only the OpenAI-compatible HTTP-compatible protocol has a production
  adapter. Additional provider protocols and routing/fallback are future
  enhancements.
- Worker concurrency coordination relies on SQLite transactions and leases;
  the default Channels layer remains single-process unless a shared layer is
  configured.
- There is not yet dedicated run/message UI beyond admin/read-only message
  API; inbox, streaming run view, and cost tracking are noted as Phase 6
  issues.
