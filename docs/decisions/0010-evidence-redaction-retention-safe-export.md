# ADR 0010: Evidence redaction, retention, legal hold, and safe export

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related issues:** #55

## Context

Evidence artifacts can contain authorization headers, cookies, API keys,
passwords, tokens, and personal data captured from authenticated targets.
Originals must remain immutable for audit and validation, but daily previews,
downloads, reports, and exports must not leak sensitive values by default.
Evidence also needs policy-driven retention, legal-hold preservation, and
controlled purge with integrity checks.

## Decision

- Extend `Engagement.evidence_policy` with validated defaults for scanning on
  capture, default redaction, purge approval, per-classification retention
  days, PII pattern selection (`EMAIL`, `PHONE`, `SSN`, `CREDIT_CARD`,
  `IPV4`), and bounded custom regex patterns. The policy is stored in SQLite
  and mirrored in the versioned Git engagement document.
- Scan captured evidence deterministically in `apps/evidence/redaction.py`.
  Store only masked previews, match hashes, and suggested placeholders in
  `EvidenceScanFinding`; never persist raw matched secrets in findings, audit
  details, events, or logs. Flagged artifacts enter an explicit review queue
  (`?requires_review=true`) and expose rescan/review actions.
- Never mutate originals in place. Generate redacted derivatives as explicit
  derived `EvidenceArtifact` rows with `derived_from`, source SHA-256,
  derivation reason, matched rule names, and a separate SHA-256. Default
  content resolution serves an existing verified redacted derivative or
  redacts verified original bytes dynamically in memory when policy requires
  it.
- Original content access requires explicit approver permission and a
  non-empty reason, is served through a separate audited endpoint path, and
  records an `EVIDENCE_ORIGINAL_ACCESSED` audit event. Purged artifacts return
  `410 Gone` and fail integrity verification closed.
- Persist `EvidenceLegalHold` records (artifact-scoped or engagement-wide) that
  block purge until explicitly released. Retention eligibility is derived from
  classification and policy; controlled purge creates `EvidencePurgeRequest`
  and `EvidencePurgeJob` records, verifies integrity/manifest consistency
  before deleting bytes, fails closed on anomalies, and requires an action-bound
  `EVIDENCE_PURGE` approval when policy requires approval (or for forced
  overrides). Approved purge requests execute after a human decision; denied
  requests are marked `DENIED` without deleting bytes.
- Add report safe-export checks in `apps/reports/services.py` and
  `apps/reports/views.py`. Restricted, flagged/unreviewed, or unredacted
  original evidence is excluded from generated report metadata and recorded as
  unsafe. Released-report export is blocked with `409` unless an explicit
  action-bound `REPORT_EXPORT_OVERRIDE` approval is granted, and override use
  is recorded in the audit trail.
- Provide a guided report evidence preparation workflow (#90). Report-linked
  evidence readiness lists excluded originals with reasons and required
  actions. Lead/operator preparation creates immutable `REDACTED` derivatives
  for eligible non-restricted artifacts (including scan-clean originals and
  flagged artifacts with open sensitive-data findings) while preserving the
  original bytes and classification. Restricted evidence stays excluded.
  Report collection discovers safe derivatives of directly and traffic-bound
  artifacts, propagates traffic binding provenance, and records the safe
  derivative id on the omitted original's exclusion entry. Export safety
  treats such an exclusion as resolved only when that derivative is embedded
  in the same regenerated snapshot; older snapshots remain blocked until
  regenerated.

## Consequences

- Existing immutable originals, append-only API behavior, and capture response
  shapes remain compatible; redaction derivatives are created on demand or
  persisted explicitly through the redaction endpoint.
- API previews/downloads default to redacted content; UI and list serializers
  expose only metadata, masked previews, and export-safety flags.
- Purge and export override approvals remain bound to the specific artifact
  digest or report, expire with approval TTLs, and cannot be reused for other
  records.
- New frontend controls on the Evidence page support review filtering,
  derivative creation, finding review, legal holds, purge requests, and
  audited original access with an explicit reason.
- The Reports page exposes evidence readiness, excluded-original reasons and
  next steps, and one-click preparation of safe derivatives without shell
  access. Regeneration updates report evidence provenance after derivatives
  are created; scan-clean artifacts still use an explicit derivative rather
  than mutating original records.
