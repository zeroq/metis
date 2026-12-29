# RUNME — Running METIS Locally

METIS is a self-hosted collaboration and orchestration platform for
**authorized penetration testing**. Use it only on engagements where you have
explicit permission to test the listed scope.

This guide covers local development: requirements, starting the backend,
dispatcher, optional agent worker, and frontend, and how to use the application.

## Requirements

| Requirement | Notes |
| --- | --- |
| Python 3.12+ | Backend, Django management commands, tests, agent runtime |
| Node.js 20+ and npm | Frontend (Node 22 tested) |
| Git | This repository is also the versioned artifact store |
| SQLite | Bundled with Python; no separate database server needed |
| Optional: `sqlite3` CLI | Inspection/backups |
| Docker | Required for the bundled recon tool pack (`dns.lookup`, `subdomain.discover`, `nmap`, `nmap.service`, `tls.inspect`, `httpx`, `http.surface`) |
| Optional: Redis + `channels-redis` | Only for cross-process WebSocket fan-out |

Recon tool manifests reference immutable digest-pinned images recorded in
`tool-adapters/recon/images.lock.json`. Build the locked images on the worker
host before running recon (the script verifies the lock, source hashes, and
manifest mapping first):

```bash
sh infrastructure/scripts/build-recon-tool-adapters.sh
```

To use a mirror registry, preserve the locked digests and run
`python3 infrastructure/scripts/recon_adapter_images.py set-registry <registry>`
then `render`; see `docs/deployment.md`.

Run the commands below from the repository root unless noted otherwise.

## 1. Backend setup

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
```

Generate a local Django secret and replace `DJANGO_SECRET_KEY` in `.env`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(50))"
```

Keep the default development paths in `.env` unless you need otherwise.
Relative paths in `.env` are resolved against the repository root, regardless
of the directory you launch a process from:

- `METIS_DB_PATH=./var/metis.sqlite3`
- `METIS_EVIDENCE_DIR=./var/evidence`
- `METIS_GIT_REPO_PATH=.`
- `DJANGO_DEBUG=True`
- `DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1`
- `CORS_ALLOWED_ORIGINS=http://localhost:5173`

Create the SQLite database and an operator account (this account can sign in
to both the frontend and Django admin):

```bash
.venv/bin/python backend/manage.py migrate
.venv/bin/python backend/manage.py createsuperuser
```

## 2. Start the backend

Terminal 1 — Django API/admin:

```bash
.venv/bin/python backend/manage.py runserver 127.0.0.1:8000
```

Backend URLs:

- API health: <http://127.0.0.1:8000/api/health/>
- API root resources: <http://127.0.0.1:8000/api/engagements/>
- Django admin: <http://127.0.0.1:8000/admin/>

Terminal 2 — durable event dispatcher (publishes persisted outbox events to
WebSocket clients):

```bash
.venv/bin/python backend/manage.py dispatch_events
```

Useful variants:

```bash
# Publish one batch and exit
.venv/bin/python backend/manage.py dispatch_events --once
```

Terminal 3 (optional) — agent runtime worker (run from the repository root):

```bash
PYTHONPATH=backend .venv/bin/python -m runtime
```

Check worker health from another terminal:

```bash
PYTHONPATH=backend .venv/bin/python -m runtime --healthcheck
```

> The runtime worker claims queued tasks in `ACTIVE` engagements, executes
> them through a configured model provider adapter, and records durable
> `AgentRun` provenance, retries, timeouts, cancellation, and structured
> progress messages. Configure at least one provider in `.env`: the example
> defaults to OpenCode free models through its OpenAI-compatible endpoint
> (`METIS_OPENAI_BASE_URL=https://opencode.ai/inference/openai/v1`,
> `METIS_OPENAI_API_KEY_ENV=OPENCODE_API_KEY`, `OPENCODE_API_KEY=...`, and a
> free model such as `METIS_DEFAULT_MODEL=deepseek-v4.1-flash-free`); for
> OpenAI use `OPENAI_API_KEY` (or the variable named by
> `METIS_OPENAI_API_KEY_ENV`), or set `OPENROUTER_API_KEY` for OpenRouter. Individual
> tasks can select `provider` (`openai_compatible` or `openrouter`) and `model`
> from the task board/detail UI; leave them blank to use
> `METIS_DEFAULT_PROVIDER` / `METIS_DEFAULT_MODEL`. Never commit real keys.
> Without a configured provider, claimed tasks fail and exhaust their
> configured retries. Model-proposed tool calls are checked against engagement
> scope, execution policy, and approval requirements before execution.

## 3. Start the frontend

Terminal 4:

```bash
cd frontend
npm ci
cp .env.example .env   # optional; leave VITE_API_BASE_URL empty for local dev
npm run dev
```

Open <http://localhost:5173>.

For local development, Vite proxies `/api`, `/admin`, and `/ws` to Django at
`http://127.0.0.1:8000`, so keep the backend on that address and leave
`VITE_API_BASE_URL` empty.

## 4. Using METIS

1. **Sign in** at <http://localhost:5173/login> with the account created by
   `createsuperuser`.
2. **Create an engagement** from *Engagements → New engagement*. Provide a
   slug, name, description, allowed tools, execution policy, and initial scope.
   Engagement documents are committed to Git under `engagements/<slug>/`.
3. **Define scope rules** on the engagement detail page. Scope defaults to
   deny; add explicit `ALLOW` rules for authorized domains, CIDRs, or URL
   prefixes and `EXCLUDE` rules for anything out of bounds. Scope changes are
   recorded in the audit trail and versioned in Git.
4. **Coordinate work with tasks** on the engagement detail page:
   - Create tasks with title, description, priority, owner, assigned agent
     (for example `recon-agent`), scope, and optional provider/model selection.
     When the worker is running, queued tasks in active engagements are claimed
     and executed automatically using the selected provider (or the worker
     default when left blank).
   - Open a task to update its fields and progress it through the workflow:
     `QUEUED → CLAIMED → RUNNING → WAITING_FOR_INPUT / WAITING_FOR_APPROVAL → COMPLETED / FAILED / CANCELLED`.
     Attempt count, worker claim, and lease fields show runtime progress.
   - Agent runs with tool-calling providers receive validated tool schemas for
     the agent's allowlisted catalog tools. Every proposed call is checked by
     the worker against engagement allowlists, argument policy, scope, and
     isolation before execution; stdout/stderr and invocation metadata are
     captured as evidence. Model text alone is never treated as tool evidence.
   - If a tool requires explicit human approval, the run pauses in
     `WAITING_FOR_APPROVAL`. After an engagement lead approves or denies the
     action, the worker resumes or cancels the same run using the action-bound
     approval record.
   - Invalid status transitions and invalid dependencies are rejected by the
     backend. Set a timeout and max retries per task; failures are requeued
     until the retry budget is exhausted.
   - Add a rationale when changing a task so the audit record explains why.
   - Structured agent messages are available read-only at
     `/api/engagements/<slug>/messages/` and surface as activity events; a full
     human inbox UI is a later feature.
5. **Follow collaboration state**:
   - *Live activity stream* shows persisted, redacted engagement events with
     actor, timestamp, event type, and correlation ID.
   - *Collaboration whiteboard* surfaces observations, blocked/waiting tasks,
     evidence links, challenges, and validated findings when present.
   - The connection badge shows `Live`, `Reconnecting`, `Connecting`, or
     `Offline`. WebSocket messages are notifications only; the UI recovers
     durable state from the REST API on reconnect and on *Refresh*.
6. **Review the audit trail** at the bottom of the engagement page. It records
   engagement, scope, task, and evidence actions with actor, timestamp,
   rationale, and correlation ID.
7. **Archive an engagement** from its detail page when work is finished. This
   is a soft delete (`ARCHIVED` status), committed to Git and audited.

Evidence capture, findings, approval gates, and reporting are available
partially through the API or are scheduled for later phases; see the API table
in [docs/development.md](docs/development.md).

### Live updates in development

The default Channels layer is in-memory and works for the single-process
development setup above. If you run the web server, dispatcher, and runtime as
separate processes in production, configure a shared layer (for example Redis):

```bash
# Install channels-redis in your deployment environment, then set:
METIS_CHANNEL_LAYER_BACKEND=channels_redis.core.RedisChannelLayer
METIS_REDIS_URL=redis://127.0.0.1:6379/0
```

If the activity stream shows `Offline`, confirm Terminals 1 and 2 are running
and that the browser can reach `/ws/engagements/<slug>/` through the Vite proxy
(or your reverse proxy in production).

## 5. Production build

```bash
cd frontend
npm run build
```

Output is written to `frontend/dist`. Serve it with a static server/reverse
proxy, and proxy `/api`, `/admin`, and `/ws` (WebSockets) to Django's ASGI
application (`config.asgi:application`). WebSockets require an ASGI server
(for example Daphne or Uvicorn) and, for cross-process fan-out, a shared
Channels layer. See [docs/deployment.md](docs/deployment.md) for deployment,
backup, and restore procedures.

## Checks

```bash
# Backend
.venv/bin/python -m pytest -q
.venv/bin/python backend/manage.py check
.venv/bin/python backend/manage.py makemigrations --check --dry-run
.venv/bin/ruff check backend

# Frontend
cd frontend
npm run lint
npm run typecheck
npm test
npm run build
```

## Troubleshooting

- **`No module named runtime`**: run from the repository root with
  `PYTHONPATH=backend .venv/bin/python -m runtime` (or `cd backend` and run
  `../.venv/bin/python -m runtime`; relative `.env` paths still resolve against
  the repository root).
- **403 on API calls / login does not stick**: confirm you are using
  <http://localhost:5173> with the Vite proxy, and that
  `CORS_ALLOWED_ORIGINS` matches the frontend origin if calling the API
  cross-origin. Behind HTTPS set `DJANGO_SECURE_COOKIES=True`.
- **Live stream stays offline**: ensure `dispatch_events` is running, the
  backend is on `127.0.0.1:8000`, and `/ws` can be proxied to
  `ws://127.0.0.1:8000`.
- **SQLite `database is locked`**: keep write operations short and avoid
  conflicting write processes; the configured busy timeout is 20 seconds.
- **Wrong/empty database or missing engagement data**: verify
  `METIS_DB_PATH` in `.env`; relative paths resolve to the repository root.
  Run `.venv/bin/python backend/manage.py showmigrations tasks` and
  `.venv/bin/python backend/manage.py migrate` from the repository root after
  pulling schema changes.
- **Docker tool blocked**: install/start Docker, verify
  `METIS_TOOL_DOCKER_BIN` points to the Docker executable, and build the
  versioned recon images with
  `sh infrastructure/scripts/build-recon-tool-adapters.sh`.

Never commit `.env`, secrets, real customer data, or unredacted evidence.
