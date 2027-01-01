# ADR 0020: Versioned `mcp.fetch` normalized result schema and observations

- **Status:** Accepted
- **Date:** 2027-01-01
- **Related:** #81, ADR 0009 (evidence-grounded observation validation),
  AGENTS.md §4.4/§4.6/§8.5/§9

## Context

`mcp.fetch` is allowlisted and invocable through the controlled MCP adapter, but
its captured stdout was not parsed by the deterministic recon normalizer. Fetch
results therefore could not become evidence-backed observations or materialize
into targets/endpoints, while fetched page content is untrusted target data that
must not be retained as facts.

## Decision

- Define `schemas/mcp-fetch-normalized.schema.json`
  (`result_schema: "mcp.fetch.result.v1"`) for normalized `mcp.fetch` results.
  The envelope preserves `parser_version` (`PARSER_VERSION`, bumped to `1.2.0`
  for this parser), `tool_id`, `tool_version`, `catalog_commit_hash`, and
  `invocation_id`; evidence linkage is attached by the existing observation
  publisher (`evidence_refs`, hashes, parser/tool provenance).
- Add a deterministic parser for the pinned `mcp-server-fetch` text format
  (`Contents of <url>:` with optional raw-content-type prefix). It emits at
  most one bounded `http` observation record per fetch containing only the
  URL-derived endpoint fields, bounded `<title>`/markdown heading title,
  content character length, and an optional content-type label. Fetched body
  content is never copied into normalized records, observations, audit
  payloads, or violations.
- Reject malformed output, error markers, `<error>Content truncated...>` /
  no-more-content markers, output-limit truncation (`output_truncated`), and
  non-zero tool exits without emitting observation records. Out-of-scope
  fetched URLs are recorded in `rejected` with scope-dependent warnings and no
  records. Failures surface as limitation observations through the existing
  pipeline.
- Register `mcp.fetch` in `SUPPORTED_TOOL_IDS` and the parser registry so tool
  output evidence receives parser provenance and observation validation
  re-parses captured stdout against claims identically to `httpx`,
  `http.surface`, `nmap`, `tls.inspect`, `dns.lookup`, and
  `subdomain.discover`.

## Consequences

- Successful in-scope `mcp.fetch` calls can materialize verified HTTP endpoints
  through the normal observation/orchestration path.
- Partial or malformed fetched pages never become endpoint facts; operators
  see limitation records instead.
- Changing the fetch output format requires a parser version/schema update and
  re-verification tests.
