# ADR 0001: Hybrid Django + SQLite + Git Architecture

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

METIS needs an operator web application, transactional operational state,
durable audit/evidence metadata, and human-reviewable versioned knowledge and
engagement artifacts. The initial deployment target is a single self-hosted
machine, and agent execution must not block HTTP requests or be lost on
restarts.

## Decision

Use a monorepository with these boundaries:

1. **Django + Django REST Framework** for the web application, authentication,
   engagement-level authorization, REST API, admin, and future WebSocket
   endpoints. Django ORM and migrations remain the source of truth for
   operational schema.
2. **SQLite** for operational state that needs transactions and efficient
   querying (engagements, memberships, scope rules, audit events, evidence
   metadata, tool invocation records, and future tasks/runs/approvals).
3. **React + TypeScript (strict) + Vite + TanStack Query** for the operator UI.
4. **Git** for versioned knowledge and artifacts (prompts, skills, agent/tool
   manifests, schemas, engagement/scope documents, and evidence manifests),
   accessed only through a dedicated Git service.
5. **Separate Python runtime process** for agent execution, sharing application
   services/contracts with Django but not running inside HTTP handlers.
6. **Local filesystem evidence store** behind a storage abstraction for raw
   binaries/tool output, with integrity metadata persisted in SQLite and
   references/manifests in Git.

Do not introduce FastAPI/SQLAlchemy/Alembic alongside Django, or treat Git as
a task queue/message broker.

## Consequences

- Operational updates use Django transactions and migrations; SQLite write
  transactions must stay short and concurrency must respect its single-writer
  model (WAL, busy timeout, bounded retries).
- Git operations are serialized and auditable; conflicts are explicit errors.
- Web and worker are independently startable/restartable processes.
- The stack remains deployable on one machine without mandatory external
  infrastructure.

## Alternatives considered

- PostgreSQL from day one (deferred; adds operational cost without a current
  requirement).
- Storing versioned knowledge directly in the database (loses human-reviewable
  Git history/provenance).
- Running agent work in Django request/background threads (violates process and
  restart boundaries).
