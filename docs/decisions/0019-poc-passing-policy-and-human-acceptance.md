# ADR 0019: Passing PoC Requirement and Explicit Human Acceptance

- **Status:** Accepted
- **Date:** 2027-01-01
- **Related issues:** #87
- **Related:** ADR 0015 (assessment coverage and completion stalls), AGENTS.md §4.4-§4.6/§7.2

## Context

Live validation (`juice-shop-live`) produced a confirmed HIGH finding whose
reproducible PoC ended `INCONCLUSIVE`: the generated script used a naive
`urllib` read against a response with a malformed/mismatched `Content-Length`,
raising `http.client.IncompleteRead`, and the orchestrator downgraded the
result because the run had no successful controlled tool invocation linked.
Assessment coverage treated `FAILED` and `INCONCLUSIVE` as settled, so the
engagement auto-completed without either a passing reproducible test or a human
decision.

## Decision

- Confirmed findings are settled only by a recorded `PASSED` reproducible
  PoC, an explicit skip rationale, or an explicit human acceptance of a
  non-passing result. A completed PoC task with no recorded result no longer
  counts as settled.
- `FAILED` and `INCONCLUSIVE` PoC results mark the PoC row `BLOCKED` with a
  reason and produce the `POC_UNSETTLED` completion blocker. The deterministic
  workflow scan (`escalate_non_passing_pocs`) creates one idempotent,
  action-bound `HUMAN_ATTENTION` approval request per non-passing PoC record
  (`provenance.source = "non_passing_poc"`), deferring while the producing run
  is still running.
- Approving that request records `finding.metadata.poc_acceptance` bound to the
  exact PoC agent run/evidence/result and emits `finding.poc_accepted`; coverage
  then treats the row as `SKIPPED` with the accepting actor and rationale. A
  later non-passing PoC run is a different record and cannot reuse an older
  acceptance. Denial leaves the PoC blocked.
- Validated agent skill, runtime prompt, and PoC task guidance require robust
  HTTP handling for malformed/mismatched `Content-Length` responses: catch
  `http.client.IncompleteRead` and capture `partial` bytes where safe rather
  than treating a truncated response as a failed reproduction.

## Consequences

- Confirmed findings with non-passing PoCs cannot silently satisfy completion;
  they block and are escalated to an explicit human decision, while unrelated
  branches continue normally.
- The history of PoC results, escalation gates, and human acceptance remains
  durable and auditable via events, approval decisions, and finding metadata.
- Existing accepted legacy rows can be upgraded by the deterministic workflow
  scan on the next orchestration pass.
