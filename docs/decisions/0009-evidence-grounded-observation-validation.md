# ADR 0009: Evidence-grounded recon observation validation

- **Status:** Accepted
- **Date:** 2026-12-28
- **Related issues:** #58

## Context

Recon observations are untrusted claims derived from tool output, yet model
observations could previously be published with run-wide evidence references
without checking that the claim was actually present in the referenced tool
result. Fabricated fields, unsupported targets, malformed records, or evidence
from unrelated runs could therefore reach observation materialization and
mutate targets/endpoints.

## Decision

- Define the versioned observation envelope and per-kind requirements in
  `schemas/observation.schema.json` (`schema_version: 1`) for host/service,
  HTTP endpoint/path, TLS certificate, DNS record, subdomain, port scan, and
  limitation/error observations.
- Treat every observed claim as untrusted input. Normalize and sanitize claim
  fields before schema validation. Observed claims must explicitly reference
  captured evidence and/or tool invocation IDs; references are never inferred
  from run-wide evidence.
- Verify observed claims deterministically against a fresh parse of the
  referenced tool invocation's immutable stdout using `recon_normalize`.
  Verification requires the invocation/evidence to belong to the same
  engagement and declared agent run, checks evidence SHA-256 integrity, and
  only accepts claims supported by the parsed record. Scope enforcement remains
  deterministic at materialization and tool execution; out-of-scope captured
  facts can therefore still trigger explicit scope-expansion gates instead of
  silently disappearing.
- Record rejected/quarantined observations with durable
  `OBSERVATION_REJECTED` orchestration decisions and `observation.rejected`
  events, without target/endpoint mutation or unrelated evidence attachment.
- Preserve model inferences and parser/tool limitations/errors as observations
  with `claim_type` `inferred`/`limitation`, but never materialize them into
  targets, endpoints, or follow-up work. Empty/error parser results produce
  linked limitation observations instead of records.
- Carry per-observation provenance (`tool_id`, `tool_version`,
  `catalog_commit_hash`, `invocation_id`, `parser_version`, evidence refs and
  SHA-256 hashes, agent run/task/message/event IDs) through AgentMessage ->
  Event -> Target/Endpoint provenance using sanitized structured fields.

## Consequences

- Replays and worker retries remain idempotent; evidence is immutable and
  linked by reference rather than copied into structured records.
- Tests and operational fixtures that materialize observations must create
  genuine captured tool invocations/evidence rather than synthetic references.
- Parser version changes are explicit provenance changes; old claims verify
  against the recorded raw output with the current deterministic parser.
