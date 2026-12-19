# ADR 0004: Optional Shared Channels Layer for Cross-Process Fan-Out

- **Status:** Proposed / deferred until real-time features land
- **Date:** 2026-12-19

## Context

Real-time activity and collaboration updates will use Django Channels/WebSockets,
but the Django web process and the separate agent runtime process must both be
able to publish timely notifications. Important state changes must not be lost
because a browser is disconnected or because a process restarts.

## Decision

- Persist important domain events and use a transactional outbox in SQLite as
  the durable source of truth.
- Use WebSockets only as notifications; clients recover state from persisted
  APIs after reconnect.
- For single-process development, an in-memory Channels layer is acceptable.
- Cross-process fan-out between web and worker requires an explicitly optional
  shared channel layer (for example Redis via `channels_redis`), configured
  through deployment settings/environment only when needed. Do not add it as a
  mandatory default dependency for the single-machine initial deployment.
- Never assume an in-memory channel layer can communicate across processes.

## Consequences

- Phase 1 deployment has no Redis dependency.
- When real-time features are implemented, deployments requiring cross-process
  fan-out must install/configure the shared layer and account for its
  operational cost.
- Outbox/event persistence and API recovery semantics must be tested
  independently of WebSocket delivery.

## Alternatives considered

- Mandatory Redis from the start (unjustified infrastructure for current
  single-process scope).
- Relying on in-memory Channels across processes (does not work and loses
  notifications on restart/disconnect).
