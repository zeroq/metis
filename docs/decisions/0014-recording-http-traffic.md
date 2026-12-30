# ADR 0014: Recording HTTP Traffic Store, Search, and Scoped Replay

- **Status:** Accepted
- **Date:** 2026-12-30
- **Related:** #70, ADR 0011 (evidence), ADR 0012 (egress), AGENTS.md
  §1.5/§4.2/§7.3/§8

## Context

METIS needs an auditable record of HTTP(S) traffic observed during authorized
assessments so agents and operators can inspect past probes, avoid duplicate
work, bind exact proof to findings, and explicitly replay a request when a new
probe is justified. Captured traffic contains credentials, tokens, personal
data, and target-controlled content, and replay is itself network egress that
must remain constrained by engagement scope and approval policy.

## Decision

- Add the `traffic` Django app with two operational models:
  - `TrafficExchange` stores bounded, sanitized metadata (method, sanitized
    URL/query, host/port/path, status, headers after redaction, media types,
    sizes, duration, timestamps) plus provenance links to the engagement,
    target, endpoint, task, agent run, tool invocation, tool ID/version,
    correlation ID, and sanitized metadata.
  - `TrafficFindingBinding` links an exchange to a finding with a role
    (`PRIMARY`, `SUPPORTING`, `VALIDATION`), note, actor, and timestamps.
- Store captured request and response bodies as immutable `EvidenceArtifact`
  rows with a new `HTTP_REQUEST` artifact type. This reuses evidence storage,
  SHA-256 integrity, redaction status, classification, retention, legal-hold,
  purge, and export-safety policy instead of creating a parallel binary store.
  Bodies are bounded by `METIS_TRAFFIC_MAX_BODY_BYTES` and headers by
  `METIS_TRAFFIC_MAX_HEADER_BYTES`; truncation is recorded in metadata.
- Capture sanitizes sensitive header values, query parameters, and URL
  credentials before storing metadata. Raw bodies remain evidence and are only
  served through the evidence access/redaction/audit path.
- Capture is implemented for explicit runtime capture (`capture_exchange`) and
  an opt-in loopback-only recording HTTP proxy used by CLI/HTTP tool execution
  when `METIS_TRAFFIC_RECORDING_ENABLED=True`. The proxy validates targets
  through `EgressPolicy` before connecting, connects to the validated IP
  (preventing DNS rebinding), captures plain HTTP exchanges, and for HTTPS
  `CONNECT` validates scope, tunnels without MITM interception, and records
  metadata only. It is skipped when an external egress proxy or non-local
  sandbox would bypass it.
- Add engagement-scoped REST endpoints under
  `/api/engagements/<slug>/traffic/` for paginated listing with search/filter
  (`search`, `method`, `status_code`, `source`, `finding`, etc.), retrieval by
  ID, bind, and unbind. Bind/unbind require engagement write permission, emit
  durable audit events and `traffic.captured`/`traffic.bound`/
  `traffic.unbound` events, and are idempotent.
- Finding confirmation accepts either directly linked non-purged evidence or
  at least one bound, non-purged, integrity-verifying traffic evidence
  artifact. Unbound, purged, missing, or tampered proof does not satisfy the
  confirmation gate when policy requires evidence.
- Add explicit programmatic replay through
  `runtime.tools.traffic_replay.replay_exchange`. Replay is runtime-only (not
  executed in a Django request) and:
  - revalidates the source URL and every redirect hop through `EgressPolicy`
    before connecting, with pinned connections and a redirect hop limit;
  - enforces blackout windows, per-target throttle, and per-target concurrency
    admission;
  - requires explicit approval bound to tool ID `traffic.replay`, the source
    exchange ID, and target URL when policy gates the replay (supervised mode,
    configured `approval_required_tools`, or state-changing methods while
    intrusive-action approval is required);
  - refuses replay when request-body evidence is missing, purged, tampered,
    or was truncated at capture; omits redacted stored headers unless supplied
    as validated per-call overrides;
  - records a `ToolInvocation` (with egress audit), captures the replay result
    as a new `TrafficExchange` with `source=REPLAY`, and writes
    `TRAFFIC_REPLAYED`/`TRAFFIC_REPLAY_BLOCKED` audit and events.
- Never replay automatically as a side effect of capture, listing, or search.
- Add an operator traffic browser at
  `/engagements/<slug>/traffic` showing sanitized exchanges, filters, detail
  provenance links to tasks/agent runs/tools/targets/findings, policy-safe
  response previews through the evidence content endpoint, and bind/unbind
  controls.

## Consequences

- Traffic metadata is searchable without decrypting or exposing body evidence;
  bodies inherit existing evidence redaction/retention/legal-hold/export rules.
- HTTPS traffic is metadata-only without a MITM CA; full HTTPS bodies require
  explicit endpoints/tools or future approved interception infrastructure.
- Replay is available to runtime code and tests, not yet exposed as an operator
  REST/UI trigger; any future trigger must enqueue runtime work and use the same
  approval contract.
- Recording proxy storage failures are logged and surfaced as capture warnings
  without crashing the proxied tool request; tool invocation provenance remains
  intact.
