# ADR 0016: Evidence Review Resolution Gate for Confirmation and Completion

- **Status:** Accepted
- **Date:** 2026-12-31
- **Related issues:** #82
- **Related:** ADR 0010 (evidence redaction/safe export), ADR 0015 (assessment coverage and completion), AGENTS.md §7.2/§7.3/§8.4

## Context

Live end-to-end validation showed that evidence flagged by the sensitive-data
scanner (`requires_review=True`, open `EvidenceScanFinding` rows) could still be
used to confirm a finding and did not prevent an engagement from completing.
Safe report export already avoided embedding unreviewed evidence, but the
finding lifecycle and completion decision were not coupled to review state.
That allowed confirmed findings and completed assessments to rely on material
whose sensitive-data disposition was still unresolved.

## Decision

- Add one deterministic utility in the evidence service layer that finds
  non-purged evidence artifacts in an engagement with `requires_review=True` or
  any `OPEN` scan finding. The utility can be scoped to a set of linked evidence
  artifact IDs.
- Apply the gate at finding confirmation: a transition to `CONFIRMED` requires
  linked validation evidence as before, and every directly linked or
  traffic-bound request/response artifact for that finding must have its review
  resolved. Resolving occurs through the existing evidence review endpoints
  (which close scan findings) or by creating a redacted derivative through the
  existing redaction path. Errors list the blocking artifact IDs.
- Apply the same gate at engagement completion through a new validated
  `completion_policy.require_evidence_review_resolved` boolean (default
  `true`). Assessment coverage snapshots expose `evidence_review` pending
  artifact summaries and append `EVIDENCE_REVIEW_PENDING` blocking items.
  Operators may explicitly disable the completion criterion in policy, but
  finding confirmation remains unconditionally gated.
- Purged/tombstoned artifacts no longer block; originals remain immutable and
  audit trails continue to record review/redaction decisions.

## Consequences

- Agents and reviewers must review or redact flagged evidence before relying on
  it to confirm a finding; automatic reviewer decisions that violate this gate
  fail and escalate rather than confirming silently.
- Engagement completion reports pending sensitive-data review alongside other
  deterministic blockers and resumes automatically after review resolution.
- Existing artifacts that were already reviewed, redacted, or clean remain
  usable without migration; completion policy validation covers the new
  optional key.
