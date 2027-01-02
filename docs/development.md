# METIS Development Guide

## Prerequisites

- Python 3.12+
- Node.js 20+ and npm (22 tested)
- Git (the repository itself stores versioned engagement documents)
- Optional: `sqlite3` CLI for backups/inspection
- Docker (recommended) for the bundled recon tool pack
  (`tool-adapters/recon/`): recon manifests declare Docker isolation and run
  pinned adapter images. Build them locally before running recon (see below).
  For single-host development without Docker, pinned in-repo adapters can
  opt in to the trusted local fallback described under "Trusted local adapter
  fallback".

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

`--healthcheck` verifies SQLite connectivity and heartbeat freshness.

Django API health checks (unauthenticated):

```bash
# Liveness probe
curl http://127.0.0.1:8000/api/health/
# Returns: {"status": "ok", "service": "metis-web"}

# Readiness probe
curl http://127.0.0.1:8000/api/health/ready/
# Returns: 200 {"status":"ok","service":"metis-web","checks":{...}}
# or 503 with safe error status if any check fails.
```

Phase 3 implements durable task claiming and bounded concurrent execution:

- Tasks are claimed atomically (`QUEUED -> CLAIMED -> RUNNING`) with worker
  ID, attempt count, timeout, retry budget, and lease expiry. Dependencies must
  be `COMPLETED`; only `ACTIVE` engagements are claimed.
- `METIS_WORKER_MAX_CONCURRENCY` bounds active runs per worker and
  `METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY` bounds active runs per engagement.
- Each attempt creates an `AgentRun` with agent/skill/tool versions and commit
  hashes, provider/model configuration (no secrets), output, usage, and
  timestamps. Expired leases are recovered as interrupted attempts and requeued
  while retries remain.
- The worker invokes the configured provider adapter
  (`METIS_DEFAULT_PROVIDER=openai_compatible`, `METIS_DEFAULT_MODEL`,
  `METIS_OPENAI_BASE_URL`, and the API-key environment variable named by
  `METIS_OPENAI_API_KEY_ENV`, default `OPENAI_API_KEY`). The example
  configuration uses OpenCode free models through its OpenAI-compatible
  endpoint (`https://opencode.ai/inference/openai/v1`), with
  `OPENCODE_API_KEY` and a free model such as `deepseek-v4.1-flash-free`
  (list models at `https://opencode.ai/inference/v1/models`). To use OpenAI
  instead, point the base URL at OpenAI and set `METIS_OPENAI_API_KEY_ENV` to
  `OPENAI_API_KEY`. Secrets are resolved from the environment or a registered
  secret manager, never stored.
- Individual tasks may select `provider` (`openai_compatible` or `openrouter`)
  and `model` from the task board/detail UI or API. The worker instantiates that
  provider for the run and records the effective provider/model in `AgentRun`
  provenance. OpenRouter reads `OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`,
  `OPENROUTER_APP_NAME`, `OPENROUTER_SITE_URL`, and optional
  `METIS_OPENROUTER_MODEL`.
- Task cancellation, timeouts, and graceful `SIGINT`/`SIGTERM` shutdown are
  recorded as run outcomes; transient provider failures are retried up to the
  task's `max_retries`.
- Agent-proposed tool calls are captured in run output metadata; automatic
  tool execution/approval handling remains Phase 4 work.

Example `.env` runtime variables:

```bash
# Default example: OpenCode free models
METIS_DEFAULT_PROVIDER=openai_compatible
METIS_DEFAULT_MODEL=deepseek-v4.1-flash-free
METIS_OPENAI_BASE_URL=https://opencode.ai/inference/openai/v1
METIS_OPENAI_API_KEY_ENV=OPENCODE_API_KEY
OPENCODE_API_KEY=<set in deployment environment or secret manager>
# Alternative: OpenAI-compatible OpenAI provider
# METIS_DEFAULT_MODEL=gpt-4o-mini
# METIS_OPENAI_BASE_URL=https://api.openai.com/v1
# METIS_OPENAI_API_KEY_ENV=OPENAI_API_KEY
# OPENAI_API_KEY=<set in deployment environment or secret manager>
# Optional OpenRouter selection per task
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
OPENROUTER_API_KEY=<set in deployment environment or secret manager>
OPENROUTER_APP_NAME=METIS
OPENROUTER_SITE_URL=http://localhost:5173
METIS_OPENROUTER_MODEL=openrouter/auto
METIS_WORKER_MAX_CONCURRENCY=2
METIS_WORKER_ENGAGEMENT_MAX_CONCURRENCY=2
METIS_WORKER_LEASE_SECONDS=600
```

Structured agent messages use `schemas/agent-message.schema.json` and are
available at `/api/engagements/<slug>/messages/` while also emitting durable
`agent.message` events through the outbox. Human operators act on questions,
evidence requests, challenges, and approval requests from the Human inbox UI
(`/engagements/<slug>/inbox`); replies are schema-validated and threaded.

Provider routing (#28) resolves candidates from task overrides, engagement
`model_policy` role/capability/default routes, global `ProviderRoute` rules,
fallback routes, UI-configured global defaults, and the environment default.
Global defaults (#63) are persisted in SQLite through `/api/provider-defaults/`
and configured in the **Provider defaults** settings UI. Only authorized
staff/operators may update them; every change records actor, timestamp,
previous/new values, and rationale in the global default audit trail. Effective
precedence is deterministic: per-task explicit `provider`/`model` override,
engagement `model_policy` routes, explicit global/fallback routes, UI global
defaults, then `METIS_DEFAULT_PROVIDER`/`METIS_DEFAULT_MODEL`. UI defaults are
read when each run resolves its route, so queued and newly scheduled tasks use
updates without a worker restart while already-running runs keep their selected
route. The API exposes only provider/model selection, read-only effective source
labels, and credential key availability (`CONFIGURED`/`MISSING`); provider API
keys and other secrets are never stored or returned.

Health-aware ordering avoids cooled-down providers, runtime errors/rate
limits/capability mismatches fall back to the next candidate, and run metadata
records the selected route, excluded candidates, attempts, and fallback reason.
Configure provider routes, health, model policy, and global defaults in the
Provider defaults / Provider & secrets UI or API.

Secret references (#31) are engagement-scoped `SecretCredential` rows stored in
the Provider & secrets UI. Runtime resolution prefers scoped managed credentials
before environment fallback and writes `SecretAccessAudit` rows without values.
Validate due credentials with
`.venv/bin/python backend/manage.py validate_due_credentials`.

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

### Health check testing

```bash
# Test liveness endpoint
curl http://127.0.0.1:8000/api/health/

# Test readiness endpoint
curl http://127.0.0.1:8000/api/health/ready/

# Test worker healthcheck
cd backend
../.venv/bin/python -m runtime --healthcheck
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
| `/api/engagements/<slug>/` | GET, PATCH, PUT, DELETE | Detail/update/archive (DELETE soft-archives as `ARCHIVED`) |
| `/api/engagements/<slug>/permanent-delete/` | DELETE | Lead/creator/staff only; requires `{"confirmation_slug": "<slug>"}`; blocked while active work, pending approvals, running tools, or legal holds exist; permanently removes records, evidence binaries, and Git workspace |
| `/api/engagements/<slug>/scope-rules/` | GET, POST | List/create scope rules |
| `/api/engagements/<slug>/scope-rules/<uuid>/` | GET, PATCH, PUT, DELETE | Rule detail/mutations |
| `/api/engagements/<slug>/audit-events/` | GET | Read-only audit trail |
| `/api/engagements/<slug>/audit-events/<uuid>/` | GET | Audit event detail |
| `/api/engagements/<slug>/evidence/` | GET, POST | List/capture evidence artifacts |
| `/api/engagements/<slug>/evidence/<uuid>/` | GET | Evidence metadata |
| `/api/engagements/<slug>/evidence/derive/` | POST | Create derived/redacted artifact |
| `/api/engagements/<slug>/evidence/<uuid>/verify/` | GET | Integrity verification |
| `/api/engagements/<slug>/evidence/<uuid>/content/` | GET | Verified content download (redacted derivative/dynamic redaction by default; `?original=true&reason=...` requires approver permission and is audited) |
| `/api/engagements/<slug>/evidence/<uuid>/redact/` | POST | Create redacted derivative with lineage and integrity metadata |
| `/api/engagements/<slug>/evidence/<uuid>/rescan/`, `.../review/` | POST | Rescan sensitive data or review flagged scan findings |
| `/api/engagements/<slug>/evidence/findings/`, `.../findings/<uuid>/review/` | GET, POST | List and review sensitive-data scan findings (masked previews only) |
| `/api/engagements/<slug>/evidence/<uuid>/purge/` | POST | Request/execute approval-gated controlled purge; fails closed on legal hold or integrity anomaly |
| `/api/engagements/<slug>/evidence/retention/`, `.../retention/run/` | GET, POST | Retention summary and controlled batch purge |
| `/api/engagements/<slug>/evidence/legal-holds/`, `.../legal-holds/<id>/release/` | GET, POST | Place/list/release artifact or engagement legal holds |
| `/api/engagements/<slug>/evidence/purge-requests/` | GET | Purge request/job status history |
| `/api/engagements/<slug>/reports/` | GET, POST | List report snapshots or generate one from confirmed findings and linked evidence |
| `/api/engagements/<slug>/reports/<uuid>/` | GET | Report detail with evidence provenance and excluded unsafe evidence metadata |
| `/api/engagements/<slug>/reports/evidence/readiness/` | GET | Report-linked evidence readiness: safe count, excluded originals, reasons, and actionable next steps |
| `/api/engagements/<slug>/reports/evidence/prepare/` | POST | Lead/operator only; create immutable safe redacted derivatives for eligible report-linked evidence (optional `artifact_ids` filter) |
| `/api/engagements/<slug>/events/` | GET | Paginated durable events; `?after=<event uuid>` returns newer events ascending for reconnect recovery |
| `/api/engagements/<slug>/events/<uuid>/` | GET | Event detail |
| `/api/engagements/<slug>/assessment/coverage/` | GET | Read-only assessment coverage, completion policy/criteria, blocking reasons, unresolved evidence/questions, and pending gates (alias: `/coverage/`) |
| `/api/engagements/<slug>/tasks/` | GET, POST | List (`?status=`) and create tasks |
| `/api/engagements/<slug>/tasks/<uuid>/` | GET, PATCH, PUT | Task detail and explicit status/field transitions; includes attempts/claim metadata |
| `/api/engagements/<slug>/tasks/<uuid>/rerun/` | POST | Lead/operator only; re-queues a `FAILED`, `CANCELLED`, or `COMPLETED` task for a new attempt with optional `rationale`; preserves attempt history |
| `/api/engagements/<slug>/messages/` | GET, POST | Paginated structured agent messages (`?message_type=`, `?task=`, `?finding=`, `?thread_id=`, `?read=`); human-authored structured message create |
| `/api/engagements/<slug>/messages/<uuid>/` | GET | Structured agent message detail with task/finding links, reply count, and per-user read state |
| `/api/engagements/<slug>/messages/inbox/` | GET | Human inbox for `QUESTION`, `EVIDENCE_REQUEST`, `CHALLENGE`, `APPROVAL_REQUEST`; `?status=unread|read`; returns `unread_count` |
| `/api/engagements/<slug>/messages/<uuid>/reply/` | POST | Validated structured human reply (`DECISION` or `APPROVAL_RESULT`); approval replies record the approval decision; supports `idempotency_key` |
| `/api/engagements/<slug>/messages/<uuid>/read/`, `.../unread/` | POST | Per-user inbox read state |
| `/api/engagements/<slug>/messages/<uuid>/thread/` | GET | Root message and threaded replies |
| `/api/engagements/<slug>/model-policy/` | GET, PUT, POST | Explicit per-engagement provider/model/fallback policy; leads only may update |
| `/api/provider-routes/`, `/api/provider-routes/<uuid>/` | GET, POST, PATCH, PUT, DELETE | Global role/tier provider routing rules; read for authenticated users, mutate for staff only |
| `/api/provider-health/`, `/api/provider-health/<uuid>/` | GET | Observed provider/model health, cooldowns, and failure summaries |
| `/api/engagements/<slug>/secret-credentials/`, `.../<uuid>/` | GET, POST, PATCH, PUT | Non-secret credential references (`ENV`, `VAULT`, `AWS_SECRETS_MANAGER`, `GCP_SECRET_MANAGER`, `AZURE_KEY_VAULT`); leads/operators only |
| `/api/engagements/<slug>/secret-credentials/<uuid>/validate/`, `.../rotate/`, `.../revoke/` | POST | Validate references, rotate reference/version after verification, and revoke; values are never accepted or returned |
| `/api/engagements/<slug>/secret-access-audits/`, `.../<uuid>/` | GET | Sanitized secret resolve/validate/rotate/register/update/revoke audit history |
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

### Evidence redaction, retention, and safe export (#55)

- `Engagement.evidence_policy` is validated on create/update and stored in the
  Git engagement document: `scan_on_capture`, `require_redaction_by_default`,
  `purge_requires_approval`, `retention_days_by_classification` (defaults
  365/365/180/90 days for PUBLIC/INTERNAL/SENSITIVE/RESTRICTED),
  `pii_patterns` (`EMAIL`, `PHONE`, `SSN`, `CREDIT_CARD`, `IPV4`), and
  `custom_patterns` (`name`, `pattern`, optional `case_insensitive`).
- Captures are scanned for secrets and PII; only masked previews and match
  hashes are stored on `EvidenceScanFinding`. Flagged artifacts appear in the
  review queue (`?requires_review=true`). Originals stay immutable; redacted
  derivatives are separate `EvidenceArtifact` rows with `derived_from`, source
  digest, derivation reason, matched rules, and their own SHA-256.
- Content previews/downloads default to a verified redacted derivative or
  in-memory dynamic redaction when policy requires it. Original access requires
  approver permission plus an explicit reason and is audited. Purged artifacts
  return `410 Gone`.
- Legal holds block purge until explicitly released. Purge verifies integrity
  and manifest consistency before deleting bytes, records
  `EvidencePurgeRequest`/`EvidencePurgeJob` rows plus audit/outbox events, and
  fails closed on anomalies. Approval-gated purges create an action-bound
  `EVIDENCE_PURGE` approval bound to the artifact SHA-256; denial leaves bytes
  untouched.
- Report generation collects evidence directly linked to confirmed findings
  and evidence referenced by `TrafficFindingBinding` rows, deduplicating
  artifacts referenced through multiple bindings and preserving binding
  role/finding/exchange provenance and incomplete-capture diagnostics (#89).
  It also discovers derived artifacts of linked originals, so a prepared
  derivative for traffic-bound evidence keeps the original binding
  provenance in the report.
- Report evidence lifecycle (#90): originals remain immutable and are never
  embedded while `require_redaction_by_default` is enabled. Readiness
  (`.../reports/evidence/readiness/`) reports excluded originals with reasons
  and actions, and lead/operator preparation
  (`.../reports/evidence/prepare/`, surfaced on the Reports page) creates
  separate `REDACTED` derivatives for eligible non-restricted artifacts,
  including scan-clean originals and flagged artifacts with sensitive-data
  findings. Restricted evidence stays excluded. Existing snapshots keep their
  original safety state until regenerated; regenerated reports include safe
  derivatives with `derived_from`/derivation provenance, mark the omitted
  original as resolved by that derivative, and no longer require an export
  override solely because the original was excluded.
- Export of a released report with unresolved unsafe evidence is blocked with
  `409` until an explicit action-bound `REPORT_EXPORT_OVERRIDE` approval is
  granted; override usage is audited.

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
- Worker lifecycle changes persist `AgentRun` provenance, task audit rows,
  outbox events (`agent_run.started/completed/failed/timed_out/cancelled/
  interrupted`, `task.claimed`, `task.retry_scheduled`), and structured
  `TASK_STATUS` progress messages.
- Structured agent messages are validated against
  `schemas/agent-message.schema.json` and persisted with sender/recipient,
  task/finding/run references, correlation ID, and redacted payload.
- Audit details and event payloads are recursively redacted for sensitive keys
  and common secret patterns before persistence or API/UI display.

### Autonomy policy and human-decision gates

Engagements default to autonomous progression after operator-approved activation
and scope. `autonomy_policy` is a validated JSON object on `Engagement`
(editable through the engagement API/UI and recorded in the Git engagement
document):

- Gates default to scope expansion (`require_scope_expansion_approval`),
  policy-designated intrusive tools
  (`require_intrusive_action_approval` + `approval_required_tools`), and
  optional report release (`require_report_release_approval`). Tools can also be
  gated together with `mode: "SUPERVISED"`.
- Gate requests are action-bound approval rows
  (`ActionType.TOOL_EXECUTION`, `SCOPE_CHANGE`, `REPORT_RELEASE`,
  `HUMAN_ATTENTION`) with rationale, target, expected impact, provenance,
  constraints, and an expiry derived from the policy TTLs. Pending gates pause
  only the affected task/branch; other ready branches continue.
- Approving a scope gate applies only the proposed ALLOW rule and resumes the
  associated observation branch. Denial, cancellation, and expiry never expand
  scope and are recorded in approval audit/outbox events. Optional report
  release approval blocks `/reports/<id>/export/` with `409` until approved.
- Blocked or ambiguous agent output (`questions`) raises an explicit
  `HUMAN_ATTENTION` request. The worker expires stale pending approvals on each
  cycle via `expire_stale_approvals`, transitioning waiting tasks/runs cleanly.
- Pending gates and decisions are exposed at
  `/api/engagements/<slug>/approvals/` with `?status=` and `?action_type=`
  filters and rendered on the Approvals page with rationale, targets, expected
  impact, constraints, and action fingerprint.

### Agent observability, budgets, and streaming (#29)

- Agent run usage, token counts, latency, provider/tool metrics, estimated cost
  (USD), and bounded streamed output are persisted on `AgentRun` and surfaced at
  `/api/engagements/<slug>/agent-runs/`, `.../<id>/` (with timeline),
  `.../<id>/timeline/`, and the aggregated `.../observability/` summary.
- Model pricing is configured via `METIS_PROVIDER_PRICING_JSON` (keys:
  `provider/model`, `model`, `provider`, `default`) with conservative defaults
  for `gpt-4o-mini` and `gpt-4o`. Costs are estimates only.
- Engagement token/cost budgets live at `/api/engagements/<slug>/agent-budget/`
  (`GET`/`PUT`/`POST`). Threshold alerts are deduplicated per budget version;
  hard-stop budgets block further model calls in the runtime worker before any
  provider request.
- Operators with task-management permission can cancel or requeue runs via
  `.../agent-runs/<id>/cancel/` and `.../requeue/`. Streamed output uses
  `complete_stream()` when `METIS_RUNTIME_LIVE_STREAMING=True`, falling back to
  non-streaming completion, with `METIS_RUNTIME_MAX_TOOL_ROUNDS` bounding tool
  rounds. The UI exposes these controls on the Agent runs page.

### Message routing, planning, and conflicts (#30)

- Structured messages can target agents, roles, humans, threads, or mentions.
  Recipient resolution persists idempotent `MessageRoute` rows and records
  orchestration decisions; routes are exposed at
  `/api/engagements/<slug>/message-routes/` and embedded on message responses.
  Messages are sent/listed at `/api/engagements/<slug>/messages/`.
- Dependency-aware engagement plans are created at `/api/engagements/<slug>/plans/`
  and materialize idempotent tasks with approval checkpoints. Plan-step
  approvals resume only the gated branch after a human decision.
- Contradictory validation results and unresolved challenges create deduplicated
  `Conflict` records at `/api/engagements/<slug>/conflicts/`. Escalations raise
  an explicit `HUMAN_ATTENTION` approval; resolutions are recorded with
  rationale at `.../conflicts/<id>/resolve/`.
- Orchestration rationale is visible at
  `/api/engagements/<slug>/orchestration-decisions/` and the Collaboration
  routing page. All transitions also emit durable events and audit entries.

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

### Knowledge review, lifecycle, and catalog operations (#33)

- Proposal endpoints live under
  `/api/engagements/<slug>/knowledge/`. Proposals can be assigned an owner and
  reviewer at `.../knowledge/<id>/assign/`; eligible reviewers are listed at
  `.../knowledge/reviewers/`.
- Reviewers can compare a proposal with the currently published version using
  `.../knowledge/<id>/diff/`. The response includes field changes, a line-level
  content diff, and prior published versions.
- Publishing a new active version for an existing `entry_id` supersedes the
  previous published version. Published entries can be retired with a rationale
  at `.../knowledge/<id>/retire/` (Git artifact removed with audit trail), or
  marked revalidated at `.../knowledge/<id>/revalidate/` with an optional
  revalidation interval.
- The catalog at `/api/knowledge/catalog/` supports `q`, `category`, `tag`, and
  `lifecycle` (`active`, `superseded`, `retired`, `all`) query parameters. The
  Knowledge page exposes the same search and lifecycle filters.
- Overdue revalidations are marked by the periodic command:

  ```bash
  .venv/bin/python backend/manage.py check_knowledge_revalidation
  ```

  Run it from cron/systemd or the deployment task scheduler. Entries marked
  `REVALIDATION_DUE` appear in `.../knowledge/revalidation-due/`; audits and
  durable events record each automatic transition.
- Agent run details include `knowledge_used` entries (knowledge ID, version,
  path, commit, title, and category) for the knowledge loaded into the run
  context; the Agent runs page surfaces this provenance.

`CatalogRegistry` loads and cross-validates tools, skills, and agents from the
Git repository. Manifest changes are covered by `backend/tests/test_catalog.py`
and runtime policy tests. Docker-isolated tools require Docker on the worker
host; tests stub sandboxes and must not run intrusive tools against external
systems.

### Recon tool pack adapters (#57)

The recon manifests (`dns.lookup`, `subdomain.discover`, `nmap`,
`nmap.service`, `tls.inspect`, `httpx`, `http.surface`) run in versioned Docker
images. Adapter source lives in `tool-adapters/recon/`; Dockerfiles pin base
images by digest (`python:3.12.11-alpine3.22`, `instrumentisto/nmap:7.95`,
`projectdiscovery/httpx:v1.9.0`) and build minimal standard-library adapters.
Build the images on the worker host before executing recon tools:

```bash
sh infrastructure/scripts/build-recon-tool-adapters.sh
```

`tool-adapters/recon/images.lock.json` is the source of truth for adapter
packaging. Each image entry records its version tag, immutable
`ghcr.io/zeroq/metis/recon-*@sha256:<digest>` reference, all locked base image
digests, and SHA-256 hashes of the Dockerfile and every adapter source file
copied into the image by that Dockerfile. `tools/*.yaml` manifests reference
those immutable digest references; they never use mutable tags. The
`.dockerignore` and verifier reject secret-looking files and Dockerfile
`ARG`/`ENV` secrets so credentials or engagement data cannot be baked into an
adapter image.

Verify the lock, base digests, source hashes, and rendered manifests (and
re-render deterministically after updating the lock):

```bash
python3 infrastructure/scripts/recon_adapter_images.py verify
python3 infrastructure/scripts/recon_adapter_images.py render --check
python3 infrastructure/scripts/recon_adapter_images.py render
```

Build the locked images on the worker host (Docker required):

```bash
sh infrastructure/scripts/build-recon-tool-adapters.sh
```

The script verifies the lock first, builds every adapter with the locked
platform, and labels it with the locked repository/tag. The GitHub Actions
workflow in `.github/workflows/recon-adapters.yml` verifies lock/manifest/source
integrity on changes, builds every adapter twice with fixed
`SOURCE_DATE_EPOCH=0` and BuildKit timestamp rewriting and compares the immutable
OCI manifest digests for reproducibility,
and publishes only when the pushed registry digest matches the digest recorded
in the lock (on a `recon-adapters-v*` tag or an explicit `workflow_dispatch`
with `publish=true`).

When adapter source or a Dockerfile changes, bump the image version as needed,
build and publish the new version to the chosen registry, then record its
immutable digest and render the catalog:

```bash
python3 infrastructure/scripts/recon_adapter_images.py record-digest \
  recon-dns sha256:<published-digest>
python3 infrastructure/scripts/recon_adapter_images.py verify
```

`record-digest` refreshes source/Dockerfile/base hashes from the reviewed
context, updates the lock and `tools/*.yaml` manifests, and fails if anything is
inconsistent. Source changes without a newly recorded digest fail verification,
so a tag or manifest can no longer drift from its source. To use an internal
mirror, copy the same immutable digests and run
`recon_adapter_images.py set-registry registry.internal/metis` followed by
`render`; this changes only image references, never commands, scope checks, or
approval policy (see `docs/deployment.md`).

Active subdomain discovery and broader service/version scans are
approval-gated; model-supplied arguments stay inside manifest allowlists and
per-target throttle policy.

### Trusted local adapter fallback (#79)

Some single-host development environments have no Docker-compatible runtime.
Pinned in-repo recon adapters (`dns.lookup`, `http.surface`,
`subdomain.discover`, `tls.inspect`) declare
`execution.trusted_local_fallback: true` in their Git manifests. This permits a
supported local-sandbox execution path only when all of these hold:

- the runtime operator explicitly sets `METIS_TOOL_TRUSTED_LOCAL_FALLBACK=True`;
- the manifest declares `trusted_local_fallback: true` (third-party/risky
  tools such as `nmap`, `nmap.service`, and `httpx` do not);
- the engagement execution policy has `require_isolation: false` and
  `METIS_TOOL_REQUIRE_ISOLATION` is not `True`;
- the configured Docker binary/daemon is unavailable at invocation time.

When Docker is available it is still used. Fallback runs use the same local
sandbox used for local tools: filtered environment, scratch working directory,
timeouts, output limits, scope/allowlist/argument validation, approval gates,
per-target throttling/concurrency admission, emergency stop, audit rows, and
evidence capture. The only additional requirement for pinned local adapters is
that their command names (`recon-dns`, `recon-http`, `recon-subdomains`,
`recon-tls`) resolve on the worker `PATH` to wrappers/executables built from the
same reviewed `tool-adapters/recon/` source. For example, in a development
shell you can place executable wrapper scripts on `PATH` that invoke
`.venv/bin/python /path/to/repo/tool-adapters/recon/recon_http.py "$@"`.
Deployments should prefer Docker isolation.

Provenance records the effective mode on each `ToolInvocation.isolation_mode`
(`local`, `docker`, or `local_trusted_fallback`); tool-output evidence
provenance includes `execution_isolation`, and report export shows the mode
next to the tool reference. A Docker-declared tool that is not opted in, or
whose policy requires isolation, fails closed without falling back.

Recon workflows are ordered for speed and efficiency: run `nmap` safe port
discovery first, then run `httpx` only against discovered open HTTP/HTTPS ports
(and any explicitly supplied in-scope URLs). Reuse existing observations and
endpoints instead of repeating identical tool calls.

Derived recon metadata is normalized and bounded:

- Target metadata stores a deterministic `inventory` of open ports, services
  (name/product/version/extrainfo/tunnel/method/CPE), per-port HTTP summaries,
  technologies with source labels, and evidence references. Inventory merges
  are idempotent and list-shaped legacy values are unwrapped.
- Endpoint metadata captures bounded page-level surface hints: query parameter
  names, form method/action/input names and types, same-origin links/scripts,
  JS route strings, and coarse auth hints. Input values, cookies, tokens, and
  response bodies are never retained, and cross-origin/out-of-scope links and
  form actions are skipped/rejected.
- Collaboration context exposed to agents includes bounded target/endpoint
  metadata, inventory, parameters/shape, provenance, and evidence metadata
  links resolved from referenced evidence artifacts.
- Follow-up web/API discovery tasks include the distilled port, service,
  technology, endpoint, and parameter summary, and are deduplicated/merged per
  target and specialist role. Every discovered endpoint is classified
  deterministically (`api` for `/api`, `/rest`, `/graphql`, API host/technology
  hints, or an explicit valid `metadata.endpoint_class`; otherwise `web`) and
  reused consistently by recon handoff and assessment coverage. Follow-up
  coverage is generated for all specialist roles present across a target's
  discovered endpoints, including in-scope endpoints materialized from bounded
  page surface hints (links, forms, JS routes, scripts) with provenance from
  the discovering observation (#83).
- Endpoint auth context is canonicalized for identity: blank/unknown and
  explicit `anonymous`/`unauthenticated` aliases all persist as `anonymous`,
  while distinct authenticated contexts stay separate variants. Discovery,
  observation materialization, follow-ups, and coverage grouping share this
  normalized key, so the same URL is not duplicated across discovery paths
  (#86; ADR 0018).
- Recon coverage is tracked durably per approved scope candidate and per
  normalized target/specialist-role/scheme/auth branch (`ReconCoverage`).
  Repeated observations merge into existing open tasks; after a branch task
  completes, only newly observed endpoints or ports enqueue incremental work,
  never duplicate tasks for already-delivered coverage. Failed recon tool calls
  retry within the task's bounded retry budget, while blocked or exhausted
  branches pause and create a durable human-attention approval instead of
  marking recon complete.
- Operators can inspect coverage, unresolved branches, skipped reasons, and
  escalations at
  `GET /api/engagements/<slug>/recon/coverage/` (engagement access is enforced
  by the engagement-scoped query).
- Sensitive-data evidence review is a hard gate for confirmation and
  completion (#82): a finding cannot transition to `CONFIRMED` while any
  directly linked or traffic-bound evidence artifact still has
  `requires_review=True` or open scan findings. Resolving each scan finding
  through review or creating a redacted derivative clears the gate. Engagement
  completion also reports pending evidence reviews under `evidence_review` and
  blocks with `EVIDENCE_REVIEW_PENDING` unless the
  `require_evidence_review_resolved` completion policy is disabled.
- `mcp.fetch` outputs use the versioned normalized result schema
  `schemas/mcp-fetch-normalized.schema.json`
  (`mcp.fetch.result.v1`). The deterministic parser retains only bounded
  URL-derived endpoint metadata and an optional title/content length — never
  fetched body content — and rejects malformed, truncated, error-marked, or
  out-of-scope fetch results without emitting observations (#81; ADR 0020).
- Agent-proposed findings auto-bind referenced in-engagement traffic
  exchanges (#88): when `publish_run_findings` creates or deduplicates a
  proposed finding, evidence refs from the proposal (`evidence_refs`,
  `request_ref`, `response_ref`) or the run output are resolved to
  non-purged engagement evidence artifacts and their captured exchanges are
  bound to the finding. Bindings use `PRIMARY` when the exchange matches the
  finding endpoint or proposal URL and `SUPPORTING` otherwise, record the
  proposing agent as `bound_by_name` with the run/proposal note, and are
  idempotent across proposal replays. Auto-bound discovery evidence is
  therefore included in `linked_artifact_ids_for_finding` and the #82 review
  gate before confirmation.
- Incomplete HTTP captures are explicit (#84; ADR 0021): malformed
  `Content-Length`/framing, premature EOF, chunked `IncompleteRead`, and
  mid-body read errors retain the bounded partial body but persist
  `response_incomplete`, `response_incomplete_reason`,
  `response_bytes_received`, `response_expected_length`, and
  `response_read_error` on exchange metadata and evidence provenance. The
  traffic API/UI and reports surface incompleteness, and incomplete traffic
  captures do not satisfy finding-confirmation evidence checks.

### Assessment coverage, completion, and stall escalation (#50)

- `Engagement.completion_policy` is a validated JSON object stored in the Git
  engagement document. It configures required test categories
  (`recon`, `web`, `api`, `validation`, `poc`), whether all approved scope units
  and discovered targets must be processed, whether endpoint tests must be
  completed or explicitly skipped with rationale, whether candidate findings and
  PoCs must be settled, whether sensitive-data evidence review must be resolved
  (`require_evidence_review_resolved`, default `true`), whether pending gates
  block completion, optional auto-completion, the no-progress window
  (`stall_no_progress_seconds`), and the repeated-failure threshold
  (`max_failed_attempts`).
- `AssessmentCoverage` stores one durable snapshot per engagement. The snapshot
  explains approved scope units, targets, endpoints, endpoint classes, auth
  contexts, required category status, confirmed and unresolved findings, PoC
  settlement, unresolved evidence/questions (including open agent
  `QUESTION`/`EVIDENCE_REQUEST` messages), pending gates, and deterministic
  completion blockers. Coverage changes emit idempotent decisions, audit rows,
  and outbox events (`assessment.coverage.updated`).
- Confirmed findings settle their PoC category only with a recorded `PASSED`
  reproducible test, an explicit skip rationale, or an explicit human
  acceptance of a non-passing result (#87; ADR 0019). `FAILED` and
  `INCONCLUSIVE` PoCs block completion with `POC_UNSETTLED` and create an
  action-bound `HUMAN_ATTENTION` gate (`provenance.source =
  "non_passing_poc"`). Approving that gate records `metadata.poc_acceptance`
  bound to the exact PoC agent run/evidence; a later non-passing run requires a
  new decision. PoC source guidance requires handling malformed/truncated
  `Content-Length` responses (capturing `IncompleteRead.partial`) so partial
  target responses do not cause false inconclusive results.
- The autonomous workflow only marks an ACTIVE engagement `COMPLETED` when all
  policy criteria are satisfied and auto-completion is enabled. Manual
  completion through the engagement API is rejected with blocking reasons while
  required coverage is missing or gates are pending. Completion is audited and
  emits `assessment.completed`; scope is never expanded automatically.
- Deterministic stall detection escalates terminally failed/exhausted tasks,
  waiting tasks with dead approvals or failed/cancelled dependencies, abandoned
  branches, and no-progress windows as explicit branch-scoped
  `HUMAN_ATTENTION` requests. Escalation decisions and
  `assessment.stall_escalated` events are idempotent, and unrelated authorized
  branches keep running.
- Operators can inspect the explanation at
  `GET /api/engagements/<slug>/assessment/coverage/` and in the engagement
  detail **Assessment coverage & completion** panel.

To backfill normalized metadata from persisted observations and repair missing
recon-to-specialist handoffs without rerunning tools, models, materialization,
or altering raw evidence (idempotent; safe to repeat):

```bash
python backend/manage.py repair_recon_handoff --engagement <slug> --verify-only
python backend/manage.py repair_recon_handoff --engagement <slug> --normalize-only --dry-run
python backend/manage.py repair_recon_handoff --engagement <slug>
```

`verify-only` reports missing inventory ports, list-shaped server metadata, and
missing follow-up tasks without changes. `--normalize-only` only backfills
derived target/endpoint metadata; the default command also creates or refreshes
deduplicated follow-up tasks and prints a verification summary.

### Execution safety, throttling, and emergency stop

Engagement `execution_policy` supports zero-disabled per-target safety limits
enforced in the runtime policy path (model output cannot override them):

- `max_requests_per_second_per_target`, `max_requests_per_minute_per_target`,
  `min_target_interval_ms`
- `max_concurrent_tool_calls_per_target`, `max_concurrent_agent_runs_per_target`
- `blackout_windows`: optional list of
  `{"start": "HH:MM", "end": "HH:MM", "timezone": "IANA", "days": ["MON"]}`.
  Empty `days` means every day; `end` earlier than `start` spans midnight.

Operators (engagement leads) can emergency-stop an engagement without modifying
scope, execution policy, or approval decisions:

```text
GET  /api/engagements/<slug>/execution/          limits, active throttling, stop state, active work
POST /api/engagements/<slug>/execution/stop/     {"reason": "..."}
POST /api/engagements/<slug>/execution/resume/   {"rationale": "..."}
```

Stopping blocks new task claims and tool calls, pauses affected tasks to
`PAUSED`, interrupts active runs with an explicit reason, and records audit and
durable events. Resume clears the stop and requeues paused tasks idempotently;
approvals still must be decided separately, and other engagements continue
normally. See `docs/decisions/0011-execution-safety-throttling-emergency-stop.md`.

### Backup and restore management commands

```bash
# Create a backup (from the backend directory)
python backend/manage.py backup_metis --target /path/to/backup --force

# Verify a backup
python backend/manage.py verify_metis /path/to/backup

# Restore from a backup
python backend/manage.py restore_metis /path/to/backup --force
```

These commands test the backup/restore pipeline as part of development
workflow. See `docs/deployment.md` for full procedural notes.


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
- **Docker tool blocked**: install/start Docker and verify `METIS_TOOL_DOCKER_BIN`
  points to the Docker executable when a manifest declares Docker isolation or
  engagement policy requires it. For single-host development without Docker,
  only pinned in-repo adapters with `trusted_local_fallback: true` can use
  `METIS_TOOL_TRUSTED_LOCAL_FALLBACK=True` as described under "Trusted local
  adapter fallback".
