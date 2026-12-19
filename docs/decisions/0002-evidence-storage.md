# ADR 0002: Append-Only Local Evidence Storage with Derived Artifacts

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

Evidence must be attributable, integrity-checkable, safely handled, and
reproducible. Large captures, screenshots, logs, and binaries are unsuitable for
routine storage in Git or the operational database. Redaction may be required
without destroying the original evidence or its provenance.

## Decision

- Store raw evidence bytes in an append-only local filesystem store behind
  `LocalEvidenceStorage`, partitioned by engagement slug with exclusive-create
  writes (`xb`) and SHA-256/size digests computed on save.
- Persist `EvidenceArtifact` metadata in SQLite: stable UUID IDs, engagement
  and related-record references, media/artifact type, storage reference,
  SHA-256, size, provenance, classification, redaction status, capture
  source/actor, and tool invocation linkage.
- Reject path traversal, absolute paths, overwrites, and invalid identifiers.
- Treat originals as immutable. Redaction or transformation creates a new
  derived artifact referencing the original (`derived_from`) with a mandatory
  derivation reason and redaction status; originals remain untouched.
- Expose verification workflows that re-read bytes and compare SHA-256/size,
  refusing content download when verification fails.
- Tool execution captures stdout/stderr as evidence artifacts linked to the
  audited `ToolInvocation`.

## Consequences

- Evidence growth is managed outside Git/SQLite; backup/restore must include the
  evidence directory with the database.
- Access control is enforced by the API; storage paths are never exposed as
  direct public URLs.
- Future storage backends (object storage, encrypted stores) can implement the
  same abstraction, but metadata/provenance stays in SQLite/Git.

## Alternatives considered

- Git LFS or committing raw evidence (conflicts with repository size and
  sensitive-data handling).
- Mutating original files during redaction (destroys integrity/provenance).
