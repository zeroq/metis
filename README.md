# METIS

METIS is a self-hosted collaboration and orchestration platform for **authorized
penetration testing**. It coordinates specialized AI agents, multiple model
providers, human operators, reviewable scope, approval gates, evidence, and
auditable engagement records.

> Use METIS only for engagements where you have explicit authorization. Scope
> checks, approval gates, and audit records are enforced by the backend/runtime,
> not only by the UI.

## Architecture at a glance

| Area | Implementation |
| --- | --- |
| Backend application | Python 3.12+, Django, Django REST Framework |
| Operational database | SQLite with WAL mode and a 20s busy timeout |
| Frontend | React + TypeScript (strict), Vite, Tailwind CSS, TanStack Query |
| Agent runtime | Separate Python worker process (`python -m runtime`) |
| Versioned knowledge/artifacts | Git (`engagements/`, `tools/`, `skills/`, schemas, agent definitions) |
| Evidence binaries | Local filesystem under `var/evidence/` behind `LocalEvidenceStorage` |
| Tool execution | Manifest allowlists, per-engagement policy, local or Docker sandbox |
| Collaboration | Persisted versioned events/outbox, Channels WebSockets, task board, audit trail |
| Deployment target | Single self-hosted machine; container-friendly |

See [docs/decisions/](docs/decisions/) for architecture decision records.

## Repository layout

```text
backend/              Django project, apps, API, agent runtime, tests
frontend/             React + TypeScript + Vite operator UI
tools/                Versioned tool and MCP server manifests
skills/               Versioned testing skills
agent-definitions/    Agent role definitions
schemas/              JSON Schema contracts for manifests
engagements/          Git-backed engagement/scope documents
docs/                 Development, deployment, and ADR documentation
var/                  Local runtime state (ignored): SQLite DB, evidence, heartbeat
```

## Quick start (development)

See [RUNME.md](RUNME.md) for step-by-step local setup, running each process,
using the application, and troubleshooting.

Prerequisites: Python 3.12+, Node.js 20+ (22 tested), npm, Git, and optionally
the `sqlite3` CLI and Docker (for the isolated recon tool pack).

```bash
# 1. Backend environment (from repository root)
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
# Replace DJANGO_SECRET_KEY in .env with a long random value.

# 2. Database and operator account
.venv/bin/python backend/manage.py migrate
.venv/bin/python backend/manage.py createsuperuser

# 3. Run Django API/admin (use an ASGI server for WebSockets in production)
.venv/bin/python backend/manage.py runserver 127.0.0.1:8000
```

In a second terminal, start the agent runtime worker:

```bash
cd backend
../.venv/bin/python -m runtime
# Health check in another terminal (DB + fresh heartbeat):
../.venv/bin/python -m runtime --healthcheck
```

In another terminal, start the durable-event dispatcher (or run it as a
supervised service; `--once` publishes one batch):

```bash
.venv/bin/python backend/manage.py dispatch_events
```

In another terminal, start the frontend:

```bash
cd frontend
npm ci
cp .env.example .env   # optional; defaults work for local dev
npm run dev
```

Open <http://localhost:5173>. The Vite dev server proxies `/api`, `/admin`, and
`/ws` to Django at <http://127.0.0.1:8000>. Sign in through the frontend login page with
the operator account created above. API authentication uses Django session
cookies with CSRF protection; the SPA obtains its CSRF token from
`GET /api/auth/session/` when it starts.

### Production build

```bash
cd frontend
npm run build          # outputs frontend/dist
```

Serve `frontend/dist` from a static web server/reverse proxy and proxy `/api`
and `/admin` to Django. Django does not currently serve the built SPA itself.
See [docs/deployment.md](docs/deployment.md).

## Checks

```bash
# Backend
.venv/bin/python -m pytest -q
.venv/bin/python backend/manage.py check
.venv/bin/python backend/manage.py makemigrations --check --dry-run

# Frontend
cd frontend
npm run lint
npm run typecheck
npm test
npm run build
```

## Configuration

Settings load `.env` from the repository root via `python-dotenv`. Key
variables (full list and deployment guidance in
[docs/deployment.md](docs/deployment.md)):

- `DJANGO_SECRET_KEY`, `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS`
- `METIS_DB_PATH` (default `./var/metis.sqlite3`)
- `METIS_GIT_REPO_PATH` (default repository root; must be a Git repository)
- `METIS_EVIDENCE_DIR` (default `./var/evidence`)
- `CORS_ALLOWED_ORIGINS` (default `http://localhost:5173`)
- `DJANGO_SECURE_COOKIES` (set `True` behind HTTPS)
- `CSRF_TRUSTED_ORIGINS` (optional comma-separated origins for CSRF checks)
- `METIS_CHANNEL_LAYER_BACKEND` (default in-memory; explicit shared layer for cross-process fan-out)
- `METIS_REDIS_URL` (used only when the Redis Channels backend is selected)
- `METIS_WORKER_POLL_INTERVAL`, `METIS_WORKER_MAX_CONCURRENCY`,
  `METIS_WORKER_HEARTBEAT_FILE`
- `METIS_TOOL_REQUIRE_ISOLATION`, `METIS_TOOL_DOCKER_BIN`
- `METIS_EGRESS_MAX_REDIRECTS`, `METIS_EGRESS_MAX_RESOLVED_ADDRESSES`,
  `METIS_EGRESS_PROXY_URL`, `METIS_EGRESS_PROXY_REQUIRED`,
  `METIS_EGRESS_DOCKER_NETWORK` (runtime egress/redirect scope enforcement)

Never commit `.env`, secrets, real customer data, or unredacted evidence.
`.env.example` contains placeholders only.

## Documentation

- [Development guide](docs/development.md) — local workflow, API conventions,
  manifests, testing, and troubleshooting.
- [Deployment guide](docs/deployment.md) — single-machine topology, SQLite/WAL,
  optional shared Channels layer, backup, and restore procedures.
- [Architecture decisions](docs/decisions/) — ADRs for the hybrid
  Django/SQLite/Git architecture, evidence storage, tool isolation, Channels
  transport, event outbox/task workflow, and Phase 3 runtime/providers/messages.
- [AGENTS.md](AGENTS.md) — engineering standards and architectural constraints.

## Current foundation status

Phase 1–3 foundations are implemented: Django/REST backend with session auth
and engagement-level capabilities, engagement/scope API with Git-backed
documents and audit trail, local evidence storage with integrity verification,
controlled tool execution with MCP/CLI adapters and Docker sandboxing,
persisted versioned events with a transactional outbox and dispatcher,
authenticated Channels WebSocket updates, persisted tasks with a state machine
and task board, an activity stream/whiteboard UI, and an agent runtime worker
with atomic durable task claiming, bounded concurrency, restart recovery,
provider-neutral model adapters, OpenAI-compatible and OpenRouter invocation,
per-task provider/model selection, structured agent messages, and run
provenance. Findings, approval gates, and reporting
remain later roadmap phases.
