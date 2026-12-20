# METIS Deployment Guide

This guide targets the initial deployment model: a **single self-hosted
machine** running the Django web process, the agent runtime worker, and a
static/reverse-proxy frontend. It is container-friendly, but no Docker Compose
or orchestration stack is required or bundled yet.

## Topology

```text
Browser
  │  HTTP(S)
  ▼
Reverse proxy / static web server
  ├── /            -> frontend/dist (static SPA)
  ├── /api/*       -> Django web process (127.0.0.1:8000)
  ├── /admin/*     -> Django web process
  ├── /ws/*        -> Django ASGI process (Channels WebSockets)
  └── /static/*    -> Django admin static files
                       │
                       ├── SQLite DB: var/metis.sqlite3 (WAL)
                       ├── Git repository: engagement documents/artifacts
                       └── Evidence store: var/evidence/ (local filesystem)

Agent runtime worker (separate process)
  ├── shared Django settings/services and SQLite DB
  ├── shared Git repository and evidence store
  └── optional shared Channels layer (Redis) only when cross-process
      real-time fan-out is enabled
```

Keep the database, Git repository, evidence directory, and `.env` outside
ephemeral container layers or temporary directories. Back them up as a
consistent set (see [Backup and restore](#backup-and-restore)).

## Configuration

Copy `.env.example` to `.env` on the host and provide real values. Never commit
`.env`.

| Variable | Purpose | Production notes |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | Django signing/session secret | Long random value; secret manager recommended |
| `DJANGO_DEBUG` | Debug mode | Must be `False` |
| `DJANGO_ALLOWED_HOSTS` | Allowed Host headers | Exact hostnames served by proxy |
| `METIS_DB_PATH` | SQLite file path | Persistent local disk, not a network filesystem |
| `METIS_GIT_REPO_PATH` | Git repository holding versioned content | Must be a writable Git repository with commits/branch |
| `METIS_EVIDENCE_DIR` | Evidence binary directory | Persistent disk; restrict filesystem permissions |
| `CORS_ALLOWED_ORIGINS` | Browser origins allowed to call API | Frontend origin(s); not `*` with credentials |
| `DJANGO_SECURE_COOKIES` | Secure session/CSRF cookies | `True` when served over HTTPS |
| `CSRF_TRUSTED_ORIGINS` | Trusted origins for CSRF checks | Comma-separated browser origins when required |
| `METIS_WORKER_POLL_INTERVAL` | Worker poll interval (seconds) | Tune with DB load |
| `METIS_WORKER_MAX_CONCURRENCY` | Worker concurrency limit | Start small on single machine |
| `METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY` | Active runs allowed per engagement | Bounds fan-out from one engagement |
| `METIS_WORKER_LEASE_SECONDS` | Claim lease duration | Recovered as interrupted after expiry |
| `METIS_WORKER_SHUTDOWN_GRACE_SECONDS` | Graceful shutdown wait | Active runs interrupted after grace |
| `METIS_WORKER_ID` | Stable worker identifier | Optional; defaults to host/pid/random |
| `METIS_WORKER_HEARTBEAT_FILE` | Worker heartbeat path | Writable local path monitored by health checks |
| `METIS_DEFAULT_PROVIDER` | Provider adapter ID | `openai_compatible` |
| `METIS_DEFAULT_MODEL` | Default model ID | Provider/model specific |
| `METIS_OPENAI_BASE_URL` | OpenAI-compatible API base URL | Use HTTPS in production |
| `METIS_OPENAI_API_KEY_ENV` | Name of API-key environment variable | Resolve from env/secret manager; never commit value |
| `METIS_PROVIDER_MAX_RETRIES` | Provider request retry count | Bounded; keep low |
| `METIS_PROVIDER_TIMEOUT_SECONDS` | Provider request timeout | Per-request cap |
| `METIS_TOOL_REQUIRE_ISOLATION` | Refuse non-Docker tools when `True` | Recommended `True` when Docker is available |
| `METIS_TOOL_DOCKER_BIN` | Docker executable | Usually `docker` |
| `METIS_CHANNEL_LAYER_BACKEND` | Channels layer class | Default in-memory is single-process only; use `channels_redis.core.RedisChannelLayer` for cross-process fan-out |
| `METIS_REDIS_URL` | Redis URL for shared Channels layer | Only used with the Redis backend; install `channels-redis` in the deployment environment |

Current settings limitation: the repository provides
`config.settings.dev` / `config.settings.base` only. `config.settings.dev`
imports `config.sqlite` to enable SQLite WAL mode and connection pragmas. For
single-machine deployment you can set `DJANGO_SETTINGS_MODULE=config.settings.dev`
with `DJANGO_DEBUG=False`; add a dedicated production settings module before
exposing a public deployment. Also configure `STATIC_ROOT`/static collection
and a production WSGI server (for example Gunicorn, installed in the deployment
environment) as needed — these are not yet wired into the base settings.

Example host environment:

```bash
export DJANGO_SETTINGS_MODULE=config.settings.dev
export DJANGO_DEBUG=False
export DJANGO_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(50))')"
export DJANGO_ALLOWED_HOSTS=metis.example.internal
export CORS_ALLOWED_ORIGINS=https://metis.example.internal
export DJANGO_SECURE_COOKIES=True
export CSRF_TRUSTED_ORIGINS=https://metis.example.internal
export METIS_DB_PATH=/var/lib/metis/metis.sqlite3
export METIS_GIT_REPO_PATH=/opt/metis
export METIS_EVIDENCE_DIR=/var/lib/metis/evidence
export METIS_WORKER_HEARTBEAT_FILE=/var/lib/metis/worker.heartbeat
export METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY=2
export METIS_DEFAULT_PROVIDER=openai_compatible
export METIS_DEFAULT_MODEL=gpt-4o-mini
export METIS_OPENAI_BASE_URL=https://api.openai.com/v1
export METIS_OPENAI_API_KEY_ENV=OPENAI_API_KEY
# Inject OPENAI_API_KEY from the host secret manager; never commit it.
# Optional cross-process real-time fan-out:
# export METIS_CHANNEL_LAYER_BACKEND=channels_redis.core.RedisChannelLayer
# export METIS_REDIS_URL=redis://127.0.0.1:6379/0
```

## Building and serving the frontend

```bash
cd /opt/metis/frontend
npm ci
npm run build
```

`frontend/dist` contains static files. Serve it from the reverse proxy and
forward `/api` and `/admin` to Django. If the frontend is served from a
different origin, set `VITE_API_BASE_URL` at build time and include the
frontend origin in `CORS_ALLOWED_ORIGINS`. When served same-origin behind the
proxy, leave `VITE_API_BASE_URL` empty.

## Running the processes

Use a process supervisor (systemd, supervisord, or container runtime) so web
and worker are independently startable and restartable.

Illustrative systemd units (adjust user, paths, and WSGI server):

```ini
# /etc/systemd/system/metis-web.service
[Unit]
Description=METIS web application
After=network.target

[Service]
User=metis
Group=metis
WorkingDirectory=/opt/metis/backend
EnvironmentFile=/opt/metis/.env
Environment=DJANGO_SETTINGS_MODULE=config.settings.dev
ExecStart=/opt/metis/.venv/bin/gunicorn config.wsgi:application --bind 127.0.0.1:8000 --workers 2
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/metis-worker.service
[Unit]
Description=METIS agent runtime worker
After=network.target metis-web.service

[Service]
User=metis
Group=metis
WorkingDirectory=/opt/metis/backend
EnvironmentFile=/opt/metis/.env
Environment=DJANGO_SETTINGS_MODULE=config.settings.dev
ExecStart=/opt/metis/.venv/bin/python -m runtime
Restart=on-failure
KillSignal=SIGTERM

[Install]
WantedBy=multi-user.target
```

Notes:

- Gunicorn is not declared in `pyproject.toml` yet; install it in the
  deployment environment or provide another WSGI/ASGI server. WebSocket
  routes (`/ws/*`) require an ASGI server (for example Daphne or Uvicorn with
  the Channels setup); `config.asgi:application` is the ASGI entry point.
- Run the durable-event dispatcher as another supervised process:
  `/opt/metis/.venv/bin/python /opt/metis/backend/manage.py dispatch_events`
  (it publishes pending outbox rows to the configured channel layer; use
  `--once` for a one-shot batch).
- `runserver` is for development only.
- Health checks:
  - Web/API: `GET /api/health/` should return `{"status": "ok", "service": "metis-web"}`.
  - Worker: `cd /opt/metis/backend && ../.venv/bin/python -m runtime --healthcheck`.
- Run migrations before starting a new release:
  `.venv/bin/python backend/manage.py migrate`.
- Ensure the service account can read/write the Git repository, evidence
  directory, SQLite directory, and heartbeat path.
- Restrict `.env`, evidence, and database files to the service account and
  administrators; do not expose host Docker socket or secrets to tool sandboxes.

## SQLite and WAL behavior

- `backend/config/sqlite.py` runs `PRAGMA journal_mode=WAL`,
  `PRAGMA synchronous=NORMAL`, and `PRAGMA foreign_keys=ON` on each SQLite
  connection when loaded through `config.settings.dev`.
- `DATABASES["default"]["OPTIONS"]` sets a 20-second busy timeout and
  `transaction_mode="IMMEDIATE"` to reduce lock-upgrade deadlocks.
- WAL allows concurrent readers with one writer. Keep write transactions short
  and never perform model-provider/network calls, Git operations, tool
  execution, or long I/O inside a transaction.
- Use atomic state transitions and uniqueness constraints for task claiming and
  deduplication; do not treat SQLite as a high-throughput message broker.
- Keep `metis.sqlite3`, `metis.sqlite3-wal`, and `metis.sqlite3-shm` on a
  local persistent filesystem (not NFS/SMB). Back up via the SQLite backup API
  or `sqlite3 .backup`, not by blindly copying only the main file while writes
  are active.
- On process start/restart, SQLite recovers WAL automatically. A restart must
  not lose queued tasks or completed evidence; persist state changes before
  acknowledging work.

## Channels layer and event dispatch

Phase 2 wires persisted events/outbox, WebSocket consumers, and an outbox
dispatcher:

- Persisted domain events / transactional outbox rows are the source of truth.
- WebSocket messages are notifications only; clients recover by refetching the
  persisted `/events/` API after reconnect (`?after=<last-seen-event-id>`).
- The default in-memory Channels layer works only for a single-process
  development setup. **Never** assume an in-memory layer communicates between
  the Django web process, dispatcher, and separate worker process.
- For cross-process fan-out install `channels-redis` in the deployment
  environment and set:
  `METIS_CHANNEL_LAYER_BACKEND=channels_redis.core.RedisChannelLayer` and
  `METIS_REDIS_URL=redis://127.0.0.1:6379/0`.
- Run `python backend/manage.py dispatch_events` under the process supervisor;
  it publishes pending outbox events and marks them dispatched after delivery
  to the channel layer.

Do not use Redis/Channels as the source of truth for tasks, events, or
findings; those remain in SQLite/outbox and Git artifacts.

## Backup and restore

### What to back up

Back up these together as one recovery point:

1. SQLite operational database (`METIS_DB_PATH`), including WAL state.
2. Evidence store (`METIS_EVIDENCE_DIR`).
3. Git repository (`METIS_GIT_REPO_PATH`) with all refs/commits containing
   knowledge, manifests, and engagement documents.
4. Configuration/secrets (`.env` or secret manager entries) **separately**,
   never in Git.

### Backup procedure

Prefer a maintenance window or pause the worker so evidence and Git writes are
quiescent; SQLite `.backup` is safe online for the database itself.

```bash
set -euo pipefail
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/var/backups/metis/${TS}"
mkdir -p "${BACKUP_DIR}"

# 1. Consistent SQLite backup
sqlite3 "${METIS_DB_PATH:-var/metis.sqlite3}" \
  ".backup '${BACKUP_DIR}/metis.sqlite3'"
sqlite3 "${BACKUP_DIR}/metis.sqlite3" "PRAGMA integrity_check;"

# 2. Git history and working documents (bundle includes all refs)
git bundle create "${BACKUP_DIR}/metis-git.bundle" --all

# 3. Evidence files (pause tool execution for a fully consistent snapshot)
tar -C "$(dirname "${METIS_EVIDENCE_DIR:-var/evidence}")" \
  -czf "${BACKUP_DIR}/evidence.tgz" "$(basename "${METIS_EVIDENCE_DIR:-var/evidence}")"

# 4. Checksums and optional off-host copy
( cd "${BACKUP_DIR}" && sha256sum metis.sqlite3 metis-git.bundle evidence.tgz > SHA256SUMS )
# rsync/copy "${BACKUP_DIR}" to encrypted off-host storage.
```

Keep the backup directory permissions restricted (it contains sensitive
engagement data). Test restores periodically.

### Restore procedure

Stop web and worker processes before restoring so no writes occur mid-restore.
Restore **all** components from the same recovery point; mixing database,
Git, and evidence from different timestamps can break provenance.

```bash
set -euo pipefail
BACKUP_DIR="/var/backups/metis/<timestamp>"

# Verify backup integrity first
( cd "${BACKUP_DIR}" && sha256sum -c SHA256SUMS )

# Stop services (example with systemd)
sudo systemctl stop metis-worker metis-web

# Restore SQLite: remove old WAL/SHM sidecars, then restore via SQLite backup
rm -f "${METIS_DB_PATH:-var/metis.sqlite3}" \
      "${METIS_DB_PATH:-var/metis.sqlite3}-wal" \
      "${METIS_DB_PATH:-var/metis.sqlite3}-shm"
sqlite3 "${BACKUP_DIR}/metis.sqlite3" \
  ".backup '${METIS_DB_PATH:-var/metis.sqlite3}'"

# Restore evidence (existing directory must be cleared to avoid stale files)
rm -rf "${METIS_EVIDENCE_DIR:-var/evidence}"
mkdir -p "$(dirname "${METIS_EVIDENCE_DIR:-var/evidence}")"
tar -xzf "${BACKUP_DIR}/evidence.tgz" \
  -C "$(dirname "${METIS_EVIDENCE_DIR:-var/evidence}")"

# Restore Git content: restore into a clean clone from the bundle, or fetch
# the bundle into an existing repository and check out the desired ref.
git clone "${BACKUP_DIR}/metis-git.bundle" /opt/metis-restored
# Validate then replace /opt/metis (preserve ownership/permissions and .env).

# Restore .env from your secret store, then verify before starting services
cd /opt/metis
.venv/bin/python backend/manage.py check
.venv/bin/python backend/manage.py migrate --check

# Verify evidence digests against SQLite metadata
.venv/bin/python backend/manage.py shell -c \
"from apps.evidence.models import EvidenceArtifact; \
from apps.evidence.services import verify_artifact_integrity; \
bad = [str(a.id) for a in EvidenceArtifact.objects.all() if not verify_artifact_integrity(a)['valid']]; \
print('invalid evidence:', bad); \
assert not bad, bad"

# Restart services
sudo systemctl start metis-web metis-worker
```

Post-restore checks:

- `GET /api/health/` returns `ok`.
- Worker `--healthcheck` passes and logs show a fresh heartbeat.
- Sample engagement API reads show scope/audit records.
- Evidence verification reports no invalid artifacts.

### Operational notes

- Back up frequently enough for the engagement tempo; preserve audit/evidence
  integrity across backups and restores.
- Never restore an old database over a newer evidence/Git set without explicit
  reconciliation.
- Rotate secrets independently; `.env` restoration does not require restoring
  the database.
- Logs should contain correlation IDs and be redacted for credentials/tokens.
