# METIS Deployment Guide

This guide targets the initial deployment model: a **single self-hosted
machine** running the Django web process, the agent runtime worker, and a
static/reverse-proxy frontend. It is container-friendly; optional systemd units
and a single-host Docker Compose helper are provided under `infrastructure/`,
but neither is required.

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
| `METIS_DEFAULT_PROVIDER` | Fallback provider adapter ID when no UI global default is configured | `openai_compatible` or `openrouter` |
| `METIS_DEFAULT_MODEL` | Fallback default model ID when no UI global default is configured | Provider/model specific |
| `METIS_OPENAI_BASE_URL` | OpenAI-compatible API base URL | For OpenCode free models use `https://opencode.ai/inference/openai/v1`; use HTTPS in production |
| `METIS_OPENAI_API_KEY_ENV` | Name of API-key environment variable | For OpenCode free models set to `OPENCODE_API_KEY`; resolve from env/secret manager, never commit value |
| `OPENCODE_API_KEY` | OpenCode API key for free/paid inference models | Inject from host secret manager; never commit |
| `OPENROUTER_API_KEY` | OpenRouter API key | Inject from host secret manager; never commit |
| `OPENROUTER_BASE_URL` | OpenRouter origin or `/api/v1` URL | Defaults to `https://openrouter.ai/api/v1` |
| `OPENROUTER_APP_NAME` | OpenRouter `X-Title` header | Deployment/app label |
| `OPENROUTER_SITE_URL` | OpenRouter `HTTP-Referer` header | Public METIS URL |
| `METIS_OPENROUTER_MODEL` | Default model when a task selects `openrouter` without one | Defaults to `openrouter/auto` |
| `METIS_PROVIDER_MAX_RETRIES` | Provider request retry count | Bounded; keep low |
| `METIS_PROVIDER_TIMEOUT_SECONDS` | Provider request timeout | Per-request cap |
| `METIS_PROVIDER_FAILURE_THRESHOLD` | Consecutive failures before route cooldown | Default `2` |
| `METIS_PROVIDER_COOLDOWN_SECONDS` | Cooldown duration for unhealthy routes | Default `60` |
| `VAULT_ADDR`, `VAULT_TOKEN` | HashiCorp Vault KV v2 backend | Server-side only; never commit |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | AWS Secrets Manager backend | Prefer instance/task role credentials |
| `GCP_PROJECT_ID`, `GOOGLE_OAUTH_ACCESS_TOKEN` | GCP Secret Manager backend | Server-side only |
| `AZURE_KEY_VAULT_URL`, `AZURE_ACCESS_TOKEN` | Azure Key Vault backend | Server-side only |
| `METIS_TOOL_REQUIRE_ISOLATION` | Refuse non-Docker tools when `True` | Recommended `True` when Docker is available |
| `METIS_TOOL_DOCKER_BIN` | Docker executable | Usually `docker` |
| `METIS_TOOL_TRUSTED_LOCAL_FALLBACK` | Allow pinned manifests marked `trusted_local_fallback: true` to use the local sandbox when Docker is unavailable | Default `False`; single-host/development only. Engagement/global `require_isolation` policy still wins; only use with reviewed pinned local adapters and never as a way to bypass isolation for risky tools |
| `METIS_EGRESS_MAX_REDIRECTS` | Maximum validated HTTP redirect hops for MCP HTTP | Default `3`; blocked hops are audited |
| `METIS_EGRESS_MAX_RESOLVED_ADDRESSES` | Maximum DNS answers validated per target | Default `32` |
| `METIS_EGRESS_PROXY_URL` | Controlled HTTP(S) egress proxy URL | Optional; injected into CLI/MCP child env and used as the deployment proxy boundary |
| `METIS_EGRESS_PROXY_REQUIRED` | Fail closed for network-capable tools unless proxy is configured | Recommended `True` on hosts where arbitrary tool children must not egress directly; a Docker `network=none` sandbox is exempt |
| `METIS_EGRESS_DOCKER_NETWORK` | Docker network override for isolated CLI tools | Empty preserves manifest network; set to a proxy-only bridge/firewalled network or `none` |
| `METIS_TRAFFIC_RECORDING_ENABLED` | Enable the experimental loopback recording proxy for local CLI/HTTP tool execution | Default `False`; skipped when an external egress proxy or non-local sandbox is used |
| `METIS_TRAFFIC_MAX_BODY_BYTES` | Maximum captured request/response body size per exchange | Default `1048576`; larger bodies are truncated and replay is refused for truncated requests |
| `METIS_TRAFFIC_MAX_HEADER_BYTES` | Maximum captured request/response header block size | Default `65536`; oversized headers are bounded/omitted from metadata |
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
# Default example: OpenCode free models (OpenAI-compatible inference API).
# For OpenAI instead use METIS_DEFAULT_MODEL=gpt-4o-mini,
# METIS_OPENAI_BASE_URL=https://api.openai.com/v1, and OPENAI_API_KEY.
export METIS_DEFAULT_PROVIDER=openai_compatible
export METIS_DEFAULT_MODEL=deepseek-v4.1-flash-free
export METIS_OPENAI_BASE_URL=https://opencode.ai/inference/openai/v1
export METIS_OPENAI_API_KEY_ENV=OPENCODE_API_KEY
# Inject OPENCODE_API_KEY from the host secret manager; never commit it.
# Optional OpenRouter provider (select per task in the UI/API):
export OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
export OPENROUTER_APP_NAME=METIS
export OPENROUTER_SITE_URL=https://metis.example.internal
# Inject OPENROUTER_API_KEY from the host secret manager; never commit it.

# Pull or build the digest-pinned recon adapter images on the worker host.
# The manifests in tools/*.yaml reference immutable registry digests from
# tool-adapters/recon/images.lock.json (currently ghcr.io/zeroq/metis/
# recon-*@sha256:...). Authenticate first if the GHCR packages are private.
# docker login ghcr.io
sh infrastructure/scripts/build-recon-tool-adapters.sh
# export METIS_OPENROUTER_MODEL=openrouter/auto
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

## Runtime network egress and redirect enforcement

Tool execution enforces scope at the runtime network-egress boundary (#49,
ADR 0012):

- Before any CLI, Docker-sandboxed, or MCP request runs, the runtime validates
  every supplied target and MCP scope argument against engagement ALLOW/EXCLUDE
  rules, resolves hostnames, and checks **all** resolved IPv4/IPv6 addresses.
  Loopback, link-local, cloud-metadata, multicast, unspecified, and reserved
  addresses are always blocked. Private/non-global ranges are blocked unless
  explicitly authorized by an engagement ALLOW CIDR rule (and still subject to
  EXCLUDE rules and safety blocks). Resolution failures and too many answers
  fail closed.
- MCP HTTP handles redirects deterministically: it revalidates each redirect
  hop before connecting, caps hops (`METIS_EGRESS_MAX_REDIRECTS`), audits
  blocked redirects, and connects to the validated IP while preserving Host
  and TLS SNI to prevent DNS rebinding.
- Allowed and blocked DNS/redirect/egress decisions are stored as sanitized
  JSON in `ToolInvocation.egress_audit` (attempted host/IP, resolved
  addresses, stage/hop, and reason). Blocked decisions also emit a durable
  `tool.egress.blocked` event. Error messages and audit records avoid full
  query strings/credentials.

**Local vs production guarantees.** In-process preflight and MCP HTTP
enforcement are always active. CLI and MCP stdio child processes are validated
before spawning, but an arbitrary child can still make its own DNS/redirect
choices or ignore proxy environment variables. For host-level enforcement in
production, configure a controlled egress proxy and a network boundary that
only permits traffic to that proxy:

```bash
export METIS_EGRESS_PROXY_URL=http://127.0.0.1:3128
export METIS_EGRESS_PROXY_REQUIRED=true
# Optional Docker network override for isolated CLI tools:
# export METIS_EGRESS_DOCKER_NETWORK=metis-egress-only
# Or disable container networking entirely:
# export METIS_EGRESS_DOCKER_NETWORK=none
```

Use a proxy/firewall network (for example, a dedicated Docker bridge whose
only route is the egress proxy) for untrusted or arbitrary tools;
`METIS_EGRESS_PROXY_REQUIRED=true` fails closed for network-capable tools when
no proxy is configured (a Docker `network=none` sandbox is treated as no
egress). Prefer the pinned recon adapter images for CLI recon because their
behavior is reviewed and digest-locked. Local development without these
optional settings gives deterministic scope/DNS preflight and MCP HTTP
protection, but cannot stop a malicious local binary from bypassing DNS or
proxy conventions.

## Recording HTTP traffic, search, and replay

METIS records captured HTTP exchanges with sanitized metadata and
evidence-backed request/response bodies (#70, ADR 0014):

- `TrafficExchange` stores searchable, bounded metadata with provenance to the
  engagement, target, endpoint, task, agent run, and tool invocation. Sensitive
  header values, URL credentials, and sensitive query values are redacted
  before persistence; full bodies live in `EvidenceArtifact` rows using the
  existing redaction, classification, retention, legal-hold, purge, and
  export-safety rules.
- Captured bodies and headers are bounded by `METIS_TRAFFIC_MAX_BODY_BYTES` and
  `METIS_TRAFFIC_MAX_HEADER_BYTES`. Truncated request bodies are never replayed.
- Set `METIS_TRAFFIC_RECORDING_ENABLED=true` to let local CLI/HTTP tool runs use
  the loopback-only recording proxy. The proxy validates each target through
  the same scope/egress policy as tool execution and connects to the validated
  IP. Plain HTTP exchanges are captured; HTTPS `CONNECT` is scope-checked and
  tunneled without TLS interception, so only metadata is recorded. The proxy is
  skipped when `METIS_EGRESS_PROXY_URL` or a non-local sandbox is in use.
- Operators browse recorded traffic in the web UI at
  `/engagements/<slug>/traffic` or via `/api/engagements/<slug>/traffic/` with
  search/filter parameters (`search`, `method`, `status_code`, `source`,
  `finding`). Bindings link exact exchanges to findings, and a finding can be
  confirmed using non-purged, integrity-verified bound traffic evidence.
- Replay is an explicit runtime operation
  (`runtime.tools.traffic_replay.replay_exchange`), never automatic. It
  revalidates every hop through the egress policy, pins connections to
  validated addresses, enforces throttling/concurrency and blackout policy, and
  requires approval bound to `traffic.replay`, the source exchange ID, and the
  target URL when policy gates the action. It writes a `ToolInvocation` with
  egress audit plus durable audit/events for allowed and blocked replays.
  Replay is not yet exposed as an operator API/UI trigger.

## Recon adapter images, mirroring, and promotion

Recon tool manifests (`dns.lookup`, `subdomain.discover`, `nmap`,
`nmap.service`, `tls.inspect`, `httpx`, `http.surface`) reference immutable
`image@sha256:<digest>` values recorded in
`tool-adapters/recon/images.lock.json`. The Dockerfiles pin their base images by
digest, and the lock also records hashes of every copied adapter source file and
the exact SHA-256 digest of each published image. CI verifies those bindings,
builds each adapter reproducibly with BuildKit timestamp rewriting, and only
publishes when the pushed digest matches the lock.

To mirror or promote images to an internal registry without changing manifest
policy boundaries:

1. Pull each image from the lock by immutable digest, for example
   `docker pull ghcr.io/zeroq/metis/recon-dns@sha256:<digest>`.
2. Push the identical digest to the mirror repository, preserving the digest.
   Never retag the source with a different build or push `latest`.
3. Point the lock at the mirror and deterministically render the tool
   manifests:
   ```bash
   python3 infrastructure/scripts/recon_adapter_images.py set-registry \
     registry.internal/metis
   python3 infrastructure/scripts/recon_adapter_images.py render
   python3 infrastructure/scripts/recon_adapter_images.py verify
   ```
   Because the digest is preserved, the mirrored image is byte-identical to the
   reviewed build. Only `container_image` references change; commands,
   allowlists, scope checks, approval flags, resource limits, and network
   policy in `tools/*.yaml` remain unchanged.
4. Run `sh infrastructure/scripts/build-recon-tool-adapters.sh` on the worker
   host or configure Docker to pull from the mirrored repository.

For a new adapter version, publish the new version tag and pass its immutable
registry digest to `recon_adapter_images.py record-digest IMAGE sha256:<digest>`.
That command updates the lock/source bindings and renders `tools/*.yaml`;
review and commit the resulting lock and manifest changes with the adapter
source change. Adapter images must never contain `.env` files, API keys,
credentials, engagement data, or other secrets; the CI verifier and
`.dockerignore` reject them.

## Running the processes

Use a process supervisor (systemd, supervisord, or container runtime) so web
and worker are independently startable and restartable.

Ready-to-copy systemd units are provided in `infrastructure/systemd/`
(`metis-web.service`, `metis-worker.service`, `metis-events.service`). They
assume the application is installed at `/opt/metis` with a virtualenv at
`/opt/metis/.venv`, configuration in `/opt/metis/.env`, and persistent data in
`/var/lib/metis`. Adjust paths, user, and settings module for your host.

```bash
sudo cp infrastructure/systemd/metis-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now metis-web metis-worker metis-events
```

Each unit hardens the service with `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `PrivateTmp=yes`, and `ReadWritePaths=/var/lib/metis
/opt/metis`. The web unit serves WSGI via Gunicorn; the worker unit runs
`python -m runtime`; the events unit runs `manage.py dispatch_events`
continuously. All three read the same `.env` and persistent data paths.

A container-based option is also provided in `infrastructure/docker/`:

```bash
cp .env.example .env   # edit values; never commit .env
docker compose --env-file .env -f infrastructure/docker/docker-compose.yml up -d --build
```

The image includes the Django backend and Gunicorn; build the frontend on the
host (`cd frontend && npm ci && npm run build`) and serve `frontend/dist` from
your reverse proxy. Compose defines `web`, `worker`, and `events` services
sharing a persistent `metis-data` volume for SQLite, Git workspace, evidence,
heartbeats, and backups, with a readiness-based health check. Run one replica
of each service; SQLite has a single writer. Put secrets in the host `.env` or
a secret manager, never in the image or Git.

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
  - Readiness: `GET /api/health/ready/` checks database connectivity (`SELECT 1`), Git repo path validity, and evidence directory existence/writability. Returns 200 with `{"status":"ok","service":"metis-web","checks":{...}}` or 503 with safe error statuses.
  - Worker: `cd /opt/metis/backend && ../.venv/bin/python -m runtime --healthcheck`.
- Management commands:
  - `python backend/manage.py backup_metis --target /path/to/backup --force`
  - `python backend/manage.py verify_metis /path/to/backup`
  - `python backend/manage.py restore_metis /path/to/backup --force`.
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

The recommended path is the built-in management command, which creates a
single verified recovery point containing a consistent SQLite copy (online
backup API), a full Git bundle, an evidence archive, and a `manifest.json` of
SHA-256 checksums:

```bash
cd /opt/metis
.venv/bin/python backend/manage.py backup_metis --target /var/lib/metis/backups/<timestamp>
.venv/bin/python backend/manage.py verify_metis /var/lib/metis/backups/<timestamp>
```

Review the manifest and copy the backup directory to encrypted off-host
storage. For ad-hoc backups, prefer a maintenance window or pause the worker so
evidence and Git writes are quiescent; SQLite `.backup` is safe online for the
database itself.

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

The built-in restore command verifies the manifest and every checksum before
extracting, rejects unsafe archive members, and stages into a fresh directory
rather than overwriting live data in place:

```bash
.venv/bin/python backend/manage.py verify_metis /var/lib/metis/backups/<timestamp>
.venv/bin/python backend/manage.py restore_metis /var/lib/metis/backups/<timestamp> \
  --target /var/lib/metis/restore-<timestamp>
```

Then stop services, review the staged `metis.sqlite3`, Git repository, and
evidence directory, and move them into place (or point `METIS_DB_PATH`,
`METIS_GIT_REPO_PATH`, and `METIS_EVIDENCE_DIR` at them) before restarting and
running the post-restore checks below.

Manual restore from an ad-hoc backup follows the same order:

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

- `GET /api/health/` returns `ok` and `GET /api/health/ready/` reports `ok`
  for database, Git repository, and evidence directory.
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
