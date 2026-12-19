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

Prerequisites: Python 3.12+, Node.js 20+ (22 tested), npm, Git, and optionally
the `sqlite3` CLI and Docker.

```bash
# 1. Backend environment (from repository root)
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
# Replace DJANGO_SECRET_KEY in .env with a long random value.

# 2. Database and operator account
.venv/bin/python backend/manage.py migrate
.venv/bin/python backend/manage.py createsuperuser

# 3. Run Django API/admin
.venv/bin/python backend/manage.py runserver 127.0.0.1:8000
```

In a second terminal, start the agent runtime worker:

```bash
cd backend
../.venv/bin/python -m runtime
# Health check in another terminal (DB + fresh heartbeat):
../.venv/bin/python -m runtime --healthcheck
```

In a third terminal, start the frontend:

```bash
cd frontend
npm ci
cp .env.example .env   # optional; defaults work for local dev
npm run dev
```

Open <http://localhost:5173>. The Vite dev server proxies `/api` and `/admin` to
Django at <http://127.0.0.1:8000>. Sign in through the frontend login page with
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
- `METIS_WORKER_POLL_INTERVAL`, `METIS_WORKER_MAX_CONCURRENCY`,
  `METIS_WORKER_HEARTBEAT_FILE`
- `METIS_TOOL_REQUIRE_ISOLATION`, `METIS_TOOL_DOCKER_BIN`

Never commit `.env`, secrets, real customer data, or unredacted evidence.
`.env.example` contains placeholders only.

## Documentation

- [Development guide](docs/development.md) — local workflow, API conventions,
  manifests, testing, and troubleshooting.
- [Deployment guide](docs/deployment.md) — single-machine topology, SQLite/WAL,
  optional shared Channels layer, backup, and restore procedures.
- [Architecture decisions](docs/decisions/) — ADRs for the hybrid
  Django/SQLite/Git architecture, evidence storage, tool isolation, and
  Channels transport.
- [AGENTS.md](AGENTS.md) — engineering standards and architectural constraints.

## Current foundation status

The repository contains the Phase 1 foundation: Django/REST backend,
engagement/scope API with authorization and audit trail, Git-backed engagement
documents, local evidence storage with artifact metadata and integrity
verification, controlled tool execution with MCP/CLI adapters and Docker
sandboxing, a React/TypeScript operator scaffold, and a heartbeat agent worker.
Task claiming/execution, persisted events/outbox, WebSockets, findings, and
reporting are tracked as later roadmap issues.
