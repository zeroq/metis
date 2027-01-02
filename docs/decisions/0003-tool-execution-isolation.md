# ADR 0003: Controlled Tool Execution with Explicit Scope and Isolation

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

Agents can propose tool calls and MCP sub-tool arguments, but model output and
target-controlled content are untrusted. Tool execution must be constrained to
engagement scope and policy, with human approval gates for high-impact actions,
bounded resources, and durable audit.

## Decision

- Define tools and MCP servers as versioned manifests validated against
  `schemas/tool.schema.json`.
- Enforce in the runtime/backend execution path:
  - engagement tool allowlist and transport allowlist;
  - CLI argument allowlists (no arbitrary model-supplied positional args);
  - MCP sub-tool allowlist plus JSON Schema validation of arguments;
  - explicit scope validation of targets and MCP scope argument paths; targets
    with leading `-`, whitespace, or control characters are rejected;
  - explicit approval gates for tools marked `requires_approval`;
  - per-engagement `execution_policy` caps (timeout, output, arguments,
    targets, memory, CPUs, required isolation), failing closed on invalid keys;
  - sandbox isolation: local execution with a stripped environment, or hardened
    Docker execution (`cap-drop=ALL`, `no-new-privileges`, read-only rootfs,
    no host mounts, explicit network, resource limits, forced cleanup on
    timeout).
- Persist every invocation attempt (including blocked/failed/timed-out) as a
  `ToolInvocation` audit record with tool/catalog provenance, arguments,
  approval flag, status, timing, exit code, and evidence references/digests.
- MCP transport uses newline-delimited JSON-RPC over stdio or Streamable HTTP
  (JSON/SSE) with timeouts and output limits.

### Amendment: trusted local adapter fallback (#79)

- A Docker-declared manifest may additionally declare
  `execution.trusted_local_fallback: true` (only reviewed pinned in-repo recon
  adapters do by default). When the runtime operator explicitly sets
  `METIS_TOOL_TRUSTED_LOCAL_FALLBACK=True`, isolation is not required by
  engagement or global policy, and Docker is unavailable on the worker host,
  the tool runs in the existing local sandbox instead.
- The fallback is deliberately not a general override: unmarked manifests and
  all tools under a `require_isolation` policy still fail closed, and the local
  path keeps every scope, allowlist, approval, limit, throttle, audit, evidence,
  and egress-proxy enforcement check.
- Each `ToolInvocation` records `isolation_mode` (`local`, `docker`, or
  `local_trusted_fallback`); evidence and report provenance carry the same
  value so operators can distinguish container-isolated execution from
  trusted local development execution.

## Consequences

- Models cannot expand scope or bypass approvals simply by emitting flags,
  URLs, or approval-sounding arguments.
- Manifests using Docker isolation require Docker on the worker host unless the
  operator opts into the trusted local fallback for an explicitly marked pinned
  adapter; global or per-engagement policy can require isolation for all tools
  and always disables fallback.
- Approval currently uses an explicit backend-approved flag; durable
  action-bound approval requests/decisions remain a later workflow issue.

## Alternatives considered

- Relying on prompt instructions or UI checks for scope (unsafe; bypassable).
- Arbitrary shell execution requested by a model (violates controlled execution
  and least privilege).
