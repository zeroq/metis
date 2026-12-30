# ADR 0012: Runtime Network Egress and Redirect Scope Enforcement

- **Status:** Accepted
- **Date:** 2026-12-30
- **Related issues:** #49; builds on ADR 0003 and AGENTS.md §8.1/§8.3

## Context

Tool manifests and the `ToolExecutor` already enforce engagement allowlists,
argument schemas, and literal-target scope before execution. That is not
enough at the network boundary: a hostname allowed by a domain rule can resolve
to a loopback, link-local, cloud-metadata, private, or excluded address; DNS
can change between validation and connection (rebinding); and an HTTP redirect
can lead a tool to an out-of-scope host or metadata address. MCP stdio and
CLI tools may perform their own network calls, while MCP HTTP and HTTP-capable
adapters may follow redirects automatically.

## Decision

- Add a shared runtime `EgressPolicy` (`runtime/tools/network_policy.py`) that:
  - evaluates every target/scope argument against `ScopeValidator` (ALLOW and
    EXCLUDE rules);
  - resolves hostnames and validates **all** IPv4 and IPv6 answers (bounded by
    `METIS_EGRESS_MAX_RESOLVED_ADDRESSES`) against scope EXCLUDE CIDRs and
    global safety blocks;
  - always blocks loopback, link-local, cloud-metadata (including IPv4-mapped
    IPv6 forms), multicast, unspecified, and reserved addresses;
  - blocks private/non-global ranges by default unless explicitly authorized
    by an engagement ALLOW CIDR rule (and not excluded);
  - records a sanitized decision for allowed and blocked preflight/DNS/redirect
    evaluations on `ToolInvocation.egress_audit` and emits a durable
    `tool.egress.blocked` event for blocked decisions.
- Validate request targets, MCP scope argument paths, and MCP HTTP manifest
  endpoints before tool execution. Model-supplied arguments cannot bypass
  scope/DNS policy because validation runs in the runtime executor, not in
  prompts or frontend code.
- Make MCP HTTP redirect handling explicit:
  - never rely on automatic `urllib` redirect following;
  - revalidate every redirect target (scope, all resolved IPs, safety) before
    connecting;
  - cap redirect hops (`METIS_EGRESS_MAX_REDIRECTS`, default 3);
  - connect to the validated IP while preserving the original `Host` header
    and TLS SNI/certificate hostname, preventing DNS rebinding between
    validation and connection;
  - record blocked redirect hops with attempted host/IP and reason.
- Provide optional deployment-level controls for arbitrary CLI and MCP stdio
  child processes that cannot be forced to honor in-process policy:
  - `METIS_EGRESS_PROXY_URL` injects controlled `HTTP_PROXY`/`HTTPS_PROXY`/
    `ALL_PROXY` variables into the filtered tool/child environment;
  - `METIS_EGRESS_DOCKER_NETWORK` overrides the isolated Docker network so an
    operator can attach containers to a proxy-only/firewalled network or
    `none`;
  - `METIS_EGRESS_PROXY_REQUIRED=true` fails closed for network-capable tools
    when no controlled proxy is configured (a network-`none` Docker sandbox is
    considered no egress).

## Guarantees and limitations

- **Always enforced in-process:** preflight scope/DNS/safety validation for
  CLI, Docker, MCP stdio, and MCP HTTP targets; MCP HTTP redirect validation,
  hop limits, DNS pinning, and sanitized audit decisions.
- **Local CLI and MCP stdio children:** the runtime validates targets before
  spawning and can inject proxy variables, but an arbitrary child process can
  ignore proxy variables or resolve/redirect independently. For strong
  host-level guarantees use a firewall/proxy-only Docker network
  (`METIS_EGRESS_DOCKER_NETWORK`, e.g. an isolated bridge whose only route is
  the egress proxy), `none` for no network, and/or
  `METIS_EGRESS_PROXY_REQUIRED=true`. Prefer the pinned recon adapters whose
  behavior is reviewed and digest-locked.
- **MCP HTTP:** revalidates and pins every request/redirect in the client, so
  it does not depend on DNS rebinding luck or external proxy behavior.

## Consequences

- A broad CIDR scope like `0.0.0.0/0` still cannot reach loopback,
  link-local, metadata, multicast, or unspecified addresses; private ranges
  require explicit CIDR scope rules and exclusions still win.
- Blocked DNS/redirect/egress decisions are attributable in
  `ToolInvocation.egress_audit` (and blocked events) without persisting
  credentials or full query strings.
- Deployment operators must configure an egress proxy/network when they need
  kernel/network-namespace enforcement for arbitrary CLI or stdio processes.
