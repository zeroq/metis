# ADR 0005: Durable Event Outbox and Persisted Task Workflow

- **Status:** Accepted and implemented in Phase 2
- **Date:** 2026-12-19

## Context

Phase 2 introduces collaboration features: persisted domain events, WebSocket
updates, a human-readable activity stream/whiteboard, a task board with
explicit lifecycle states, and an auditable human action trail. SQLite remains
the operational database and Git remains the versioned artifact store.

## Decision

- Store versioned domain events in `apps.events.Event` with engagement, actor,
  event type, schema version, JSON payload, correlation IDs, and dispatch
  metadata (dispatched timestamp, attempts, last error). Sensitive values are
  recursively redacted before persistence.
- Treat events as a transactional outbox: state-changing services write the
  event in the same `transaction.atomic()` block as the domain change, except
  for Git writes which remain outside database transactions. A dispatcher
  (`manage.py dispatch_events`) publishes pending rows through the Channels
  layer and marks them dispatched only after success; failed rows remain
  pending for retry.
- Expose read-only persisted event APIs with pagination and `?after=<event id>`
  cursor recovery so clients reconstruct durable state after reconnect.
  WebSocket messages are transient notifications only.
- Store tasks in `apps.tasks.Task` with explicit statuses, owner/assigned agent,
  priority, scope, dependencies, and timestamps. Enforce allowed transitions
  and dependency integrity (same engagement, no self/cycles) in services.
  Task management requires the `tasks.manage` capability (creator, `LEAD`,
  `OPERATOR`, staff); all members can read tasks.
- Extend `EngagementAuditEvent` with rationale and correlation IDs, redact
  sensitive values, and record task/evidence actions alongside existing
  engagement/scope actions.

## Consequences

- WebSocket disconnects or dispatcher restarts cannot lose durable records;
  clients recover through the events API.
- Event payload and audit storage grows in SQLite; events are indexed by
  engagement/type/time and pending dispatch state, and can be archived later if
  needed.
- Cross-process real-time delivery still requires the optional shared Channels
  layer documented in ADR 0004.
- Phase 3 can build durable task claiming/execution on the persisted task model
  without changing the API shape.

## Alternatives considered

- Sending events directly to WebSockets inside HTTP handlers (loses events on
  disconnect/restart; couples request lifecycle to real-time delivery).
- Storing collaboration history in Git commits per event (too noisy and slow
  for operational updates; Git remains for versioned engagement/finding
  artifacts).
- Allowing arbitrary task status changes (loses workflow invariants and clear
  audit semantics).
