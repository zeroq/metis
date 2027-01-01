# ADR 0021: Explicit incomplete HTTP capture metadata

- **Status:** Accepted
- **Date:** 2027-01-01
- **Related:** #84, ADR 0014 (recording HTTP traffic), AGENTS.md
  §1.5/§7.3/§8.4/§9

## Context

A captured response with malformed framing (`Content-Length` mismatch,
conflicting/invalid length, incomplete chunked framing, or a mid-body read
error) could leave a partial body stored as if it were a complete HTTP
exchange. Consumers, validators, and reports were unable to distinguish the
partial capture from complete evidence.

## Decision

- Add bounded response-read helpers around pinned HTTP connections that
  validate `Content-Length`/`Transfer-Encoding` framing, retain partial bytes
  from `http.client.IncompleteRead.partial` and bounded reads, and report
  `BoundedResponseRead` diagnostics: `size_truncated`, `bytes_received`,
  `expected_length`, `incomplete_reason`, and `read_error`.
- Recording proxy and replay paths use the helper. Normal responses keep
  bounded streaming/capture behavior (proxy streams all bytes while retaining
  only the bounded prefix). Malformed framing and incomplete reads are never
  classified as complete responses; capture warnings/errors are recorded.
- `capture_exchange` persists explicit metadata on `TrafficExchange.metadata`:
  `response_incomplete`, `response_incomplete_reason` (`size_limit`,
  `malformed_content_length`, `incomplete_read`), `response_bytes_received`,
  `response_expected_length`, and `response_read_error`, while preserving
  legacy `response_body_truncated` for size-cap truncation.
- Response/request evidence `provenance` records the same completeness fields
  (`body_incomplete`, `incomplete_reason`, `bytes_received`,
  `expected_length`, `read_error` alongside `body_truncated` and
  `original_size_bytes`).
- Expose the fields explicitly in the traffic API/serializer and traffic
  browser UI. Reports render an explicit "Capture incomplete" marker and
  expose capture completeness fields in evidence provenance metadata. Finding
  confirmation does not accept an incomplete/truncated traffic capture as
  validation evidence.

## Consequences

- Partial captures remain available as evidence for triage, but are clearly
  labeled and cannot silently satisfy confirmation or report as complete.
- Existing size-bounded captures now also carry completeness metadata while
  retaining existing metadata keys for compatibility.
