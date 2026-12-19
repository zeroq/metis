# METIS Development Guide

## Prerequisites

- Python 3.12+
- Node.js 20+ and npm (22 tested)
- Git (the repository itself stores versioned engagement documents)
- Optional: `sqlite3` CLI for backups/inspection
- Optional: Docker for manifests that declare Docker isolation (`httpx`, `nmap`)

## Backend setup

Run from the repository root:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
```

Generate a local secret for `.env`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(50))"
```

Apply migrations, create an operator, and run the API:

```bash
.venv/bin/python backend/manage.py migrate
.venv/bin/python backend/manage.py createsuperuser
.venv/bin/python backend/manage.py runserver 127.0.0.1:8000
```

Django settings live in `backend/config/settings/base.py`; the development
module (`config.settings.dev`) imports `config.sqlite`, which enables SQLite
WAL mode, `synchronous=NORMAL`, and foreign keys on each connection.

### Agent runtime worker

The runtime is a separate process. Django settings and shared application code
are reused, but agent work must not run inside HTTP request handlers.

```bash
cd backend
../.venv/bin/python -m runtime
```

The worker writes its heartbeat on each poll cycle and removes it on graceful
shutdown (`SIGINT`/`SIGTERM`). Health check:

```bash
cd backend
../.venv/bin/python -m runtime --healthcheck
```

`--healthcheck` verifies SQLite connectivity and heartbeat freshness. During
Phase 2/3 the loop only polls; durable task claiming lands with issue #13.

### Frontend setup

```bash
cd frontend
npm ci
cp .env.example .env   # optional; leave VITE_API_BASE_URL empty for same-origin/proxy
npm run dev
```

Vite serves <http://localhost:5173> and proxies `/api`, `/admin`, and `/ws` to
`http://127.0.0.1:8000` (or `ws://127.0.0.1:8000` for WebSockets). Frontend checks:

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

## Tests and quality checks

```bash
# All backend tests (pytest-django, config in pyproject.toml)
.venv/bin/python -m pytest -q

# Django checks and pending migrations
.venv/bin/python backend/manage.py check
.venv/bin/python backend/manage.py makemigrations --check --dry-run

# Lint
.venv/bin/ruff check backend
```

Guidelines:

- Add Django migrations for model changes; never edit applied migrations.
- Keep views/serializers thin; put business rules in services/domain modules.
- Enforce authorization at the object/engagement level in backend code.
- Persist important state changes and audit events transactionally; avoid
  network, model-provider, Git, or long-running work inside DB transactions.
- Treat tool/model/target output as untrusted data; never let it override scope,
  approval, or system policy.
- Do not weaken tests to make a change pass. Add tests for success, failure, and
  security boundaries.

## API overview

Session authentication is used (`SessionAuthentication`); all endpoints require
authentication unless noted. All engagement-scoped endpoints resolve the
engagement through membership/staff access and return `404` when the user cannot
see it. Mutations also require the appropriate engagement capability.

| Endpoint | Methods | Notes |
| --- | --- | --- |
| `/api/health/` | GET | Unauthenticated health response `{status, service}` |
| `/api/auth/session/` | GET | Current session `{authenticated, user}`; sets CSRF cookie |
| `/api/auth/login/` | POST | Session login; CSRF-protected; returns session user |
| `/api/auth/logout/` | POST | Flush session and rotate CSRF token |
| `/api/engagements/` | GET, POST | List/create accessible engagements |
| `/api/engagements/<slug>/` | GET, PATCH, PUT, DELETE | Detail/update/archive (DELETE archives) |
| `/api/engagements/<slug>/scope-rules/` | GET, POST | List/create scope rules |
| `/api/engagements/<slug>/scope-rules/<uuid>/` | GET, PATCH, PUT, DELETE | Rule detail/mutations |
| `/api/engagements/<slug>/audit-events/` | GET | Read-only audit trail |
| `/api/engagements/<slug>/audit-events/<uuid>/` | GET | Audit event detail |
| `/api/engagements/<slug>/evidence/` | GET, POST | List/capture evidence artifacts |
| `/api/engagements/<slug>/evidence/<uuid>/` | GET | Evidence metadata |
| `/api/engagements/<slug>/evidence/derive/` | POST | Create derived/redacted artifact |
| `/api/engagements/<slug>/evidence/<uuid>/verify/` | GET | Integrity verification |
| `/api/engagements/<slug>/evidence/<uuid>/content/` | GET | Verified content download |
| `/api/engagements/<slug>/events/` | GET | Paginated durable events; `?after=<event uuid>` returns newer events ascending for reconnect recovery |
| `/api/engagements/<slug>/events/<uuid>/` | GET | Event detail |
| `/api/engagements/<slug>/tasks/` | GET, POST | List (`?status=`) and create tasks |
| `/api/engagements/<slug>/tasks/<uuid>/` | GET, PATCH, PUT | Task detail and explicit status/field transitions |
| `/ws/engagements/<slug>/` | WebSocket | Session-authenticated live event notifications (`connection.ready`, `event`, `ping`/`pong`) |

Engagement and scope mutations require the creator, an engagement `LEAD`, or
staff/superuser. Evidence capture and task management require creator, `LEAD`,
`OPERATOR`, or staff. Membership roles are `LEAD`, `OPERATOR`, `REVIEWER`, and
`OBSERVER`; `apps/accounts/permissions.py` is the single capability service
used by API views and WebSocket consumers (`EngagementConsumer`). Scope changes
and engagement lifecycle changes append `EngagementAuditEvent` rows and commit
`engagements/<slug>/engagement.yaml` through `GitStoreService`. Task and
evidence changes append audit rows and durable outbox `Event` rows in the same
transaction.

### Events, WebSockets, and tasks

- `Event` rows (`apps.events`) are versioned, sanitized durable records and
  transactional outbox rows. Publish pending events with:
  `.venv/bin/python backend/manage.py dispatch_events` (continuous) or
  `dispatch_events --once`.
- The in-memory Channels layer works for single-process development only. For
  cross-process fan-out install `channels-redis` and configure
  `METIS_CHANNEL_LAYER_BACKEND=channels_redis.core.RedisChannelLayer` plus
  `METIS_REDIS_URL`.
- WebSocket clients receive transient notifications; activity/whiteboard views
  always recover from the persisted `/events/` API (use `?after=` after
  reconnect). Unauthenticated sockets close with `4401`; inaccessible
  engagements close with `4404`.
- Task status transitions are explicit (`QUEUED -> CLAIMED -> RUNNING ->
  WAITING_FOR_INPUT/WAITING_FOR_APPROVAL -> COMPLETED` etc.); invalid
  transitions return `400`. Audit rationale can be supplied during updates.
- Audit details and event payloads are recursively redacted for sensitive keys
  and common secret patterns before persistence or API/UI display.

Frontend API contracts mirror these serializers in
`frontend/src/types/api.ts`; update backend contracts, frontend types, and tests
together.

## Versioned knowledge and manifests

- `tools/*.yaml` — CLI/MCP tool manifests validated by `schemas/tool.schema.json`.
- `skills/**/*.yaml` — skills validated by `schemas/skill.schema.json`.
- `agent-definitions/**/*.yaml` — role definitions validated by
  `schemas/agent.schema.json`.
- `engagements/<slug>/engagement.yaml` — generated/updated by engagement and
  scope services, committed with actor attribution.
- `schemas/` — JSON Schema contracts; keep manifests and validators in sync.

`CatalogRegistry` loads and cross-validates tools, skills, and agents from the
Git repository. Manifest changes are covered by `backend/tests/test_catalog.py`
and runtime policy tests. Docker-isolated tools require Docker on the worker
host; tests stub sandboxes and must not run intrusive tools against external
systems.

## Development caveats

- Run `python -m runtime` with `backend/` as the working directory (or put
  `backend/` on `PYTHONPATH`); it is not installed as a top-level module in the
  repository root.
- `config.settings.dev` is the current settings module. There is no separate
  production settings profile yet; use `DJANGO_DEBUG=False` and review
  `docs/deployment.md` before exposing a deployment.
- SQLite is the single-writer operational database. Keep write transactions
  short and avoid using it as a high-throughput message broker.
- `.gitnexus/`, `.claude/`, `.env`, `var/`, `node_modules/`, and build output
  are ignored. Do not force-add generated or secret files.

## Troubleshooting

- **`No module named runtime`**: run from `backend/` (`cd backend &&
  ../.venv/bin/python -m runtime`) or set `PYTHONPATH=backend`.
- **Frontend API calls fail with 403**: sign in through the frontend login page
  to obtain a session cookie, and confirm `CORS_ALLOWED_ORIGINS` includes the
  frontend origin when not using the Vite proxy. If cookies are enabled outside
  local HTTP, confirm `DJANGO_SECURE_COOKIES` matches the served scheme and add
  the browser origin to `CSRF_TRUSTED_ORIGINS` when needed.
- **SQLite `database is locked`**: ensure long write transactions are avoided
  and only one worker/web write path is active; the configured busy timeout is
  20 seconds.
- **Docker tool blocked**: `httpx`/`nmap` require Docker when isolation is
  enforced, and `METIS_TOOL_DOCKER_BIN` must point to the executable.
