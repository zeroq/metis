import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
} from "./testUtils";

function page<T>(results: T[]) {
  return { count: results.length, next: null, previous: null, results };
}

const target = {
  id: "44444444-4444-4444-4444-444444444444",
  kind: "DOMAIN",
  identifier: "app.example.local",
  name: "App",
  description: "",
  metadata: {},
  discovery_source: "manual",
  discovered_by: "lead",
  confidence: "MEDIUM",
  validation_status: "UNVALIDATED",
  provenance: [
    {
      source: "manual",
      actor: "lead",
      task_id: null,
      agent_run_id: null,
      discovered_at: "2026-12-19T10:00:00Z",
    },
  ],
  source_task_id: null,
  source_agent_run_id: null,
  task_ids: [],
  finding_ids: [],
  evidence_ids: [],
  endpoint_count: 1,
  first_seen_at: "2026-12-19T10:00:00Z",
  last_seen_at: "2026-12-19T10:00:00Z",
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:00:00Z",
};

const endpoint = {
  id: "55555555-5555-5555-5555-555555555555",
  target_id: target.id,
  method: "GET",
  scheme: "https",
  host: "app.example.local",
  port: null,
  path: "/login",
  url: "https://app.example.local/login",
  auth_context: "anonymous",
  parameters: {},
  parameter_shape: [],
  behavior: "Login page",
  request_ref: "",
  response_ref: "",
  technology_hints: ["django"],
  confidence: "MEDIUM",
  validation_status: "VALIDATED",
  normalized_key: "a".repeat(64),
  discovery_source: "manual",
  discovered_by: "lead",
  provenance: [],
  metadata: {},
  source_task_id: null,
  source_agent_run_id: null,
  task_ids: [],
  finding_ids: [],
  evidence_ids: [],
  first_seen_at: "2026-12-19T10:00:00Z",
  last_seen_at: "2026-12-19T10:00:00Z",
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:00:00Z",
};

const artifact = {
  id: "66666666-6666-6666-6666-666666666666",
  artifact_type: "HTTP_RESPONSE",
  media_type: "text/plain; charset=utf-8",
  storage_ref: "acme-web/abc",
  sha256: "b".repeat(64),
  size_bytes: 42,
  classification: "SENSITIVE",
  redaction_status: "ORIGINAL",
  provenance: { source: "manual" },
  captured_by: "lead",
  capture_source: "HUMAN",
  tool_invocation: null,
  tool_id: "",
  tool_version: "",
  agent_run_id: null,
  task_id: null,
  finding_id: null,
  endpoint_id: null,
  target_id: target.id,
  derived_from: null,
  derivation_reason: "",
  created_at: "2026-12-19T10:10:00Z",
  last_verified_at: null,
};

const finding = {
  id: "77777777-7777-7777-7777-777777777777",
  title: "SQL injection in search",
  description: "UNION-based injection confirmed in parameter q.",
  severity: "HIGH",
  confidence: "MEDIUM",
  status: "NEW",
  target_id: target.id,
  endpoint_id: endpoint.id,
  reported_by: "operator",
  reported_by_agent_run_id: null,
  validation_rationale: "",
  reviewed_by: null,
  reviewed_at: null,
  duplicate_of_id: null,
  duplicate_ids: [],
  task_ids: [],
  evidence_ids: ["evidence-1"],
  metadata: {},
  transitions: [
    {
      id: "t1",
      from_status: "",
      to_status: "NEW",
      actor: "operator",
      rationale: "Finding reported.",
      metadata: {},
      created_at: "2026-12-19T10:20:00Z",
    },
  ],
  challenges: [
    {
      id: "c1",
      finding_id: "77777777-7777-7777-7777-777777777777",
      kind: "CHALLENGE",
      message: "Requires a second reproduction.",
      status: "OPEN",
      raised_by: "reviewer",
      raised_by_agent_run_id: null,
      resolution: "",
      resolved_by: "",
      resolved_at: null,
      created_at: "2026-12-19T10:25:00Z",
    },
  ],
  created_at: "2026-12-19T10:20:00Z",
  updated_at: "2026-12-19T10:20:00Z",
};

const approval = {
  id: "88888888-8888-8888-8888-888888888888",
  status: "PENDING",
  action_type: "TOOL_EXECUTION",
  tool_id: "httpx",
  tool_version: "1.0.0",
  targets: ["https://app.example.local"],
  action: {},
  action_fingerprint: "c".repeat(64),
  rationale: "Probe the authorized target.",
  expected_impact: "Read-only requests.",
  constraints: {},
  task_id: null,
  agent_run_id: null,
  requested_by: "operator",
  provenance: {},
  expires_at: "2026-12-20T10:00:00Z",
  decided_at: null,
  decision: null,
  created_at: "2026-12-19T10:30:00Z",
  updated_at: "2026-12-19T10:30:00Z",
};

describe("Phase 4 operator workflows", () => {
  it("discovers targets and endpoints with provenance", async () => {
    const posted: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/targets/" && method === "GET") {
          return jsonResponse(page([target]));
        }
        if (url === "/api/engagements/acme-web/endpoints/" && method === "GET") {
          return jsonResponse(page([endpoint]));
        }
        if (method === "POST" && url.endsWith("/targets/")) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posted.push({ url, body });
          return jsonResponse(target, 201);
        }
        if (method === "POST" && url.endsWith("/endpoints/")) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posted.push({ url, body });
          return jsonResponse(endpoint, 201);
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/targets",
    });

    expect(
      (await screen.findAllByText("DOMAIN:app.example.local")).length,
    ).toBeGreaterThan(0);
    expect(screen.getByText("GET https://app.example.local/login")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Identifier"), {
      target: { value: "api.example.local" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Discover target" }));
    await waitFor(() =>
      expect(posted.some((call) => call.url.endsWith("/targets/"))).toBe(true),
    );

    fireEvent.change(screen.getByLabelText("Host"), {
      target: { value: "app.example.local" },
    });
    fireEvent.change(screen.getByLabelText("Path"), {
      target: { value: "/admin" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Discover endpoint" }));
    await waitFor(() =>
      expect(posted.some((call) => call.url.endsWith("/endpoints/"))).toBe(true),
    );
    expect(posted.find((call) => call.url.endsWith("/targets/"))?.body).toMatchObject({
      kind: "DOMAIN",
      identifier: "api.example.local",
      discovery_source: "manual",
    });
    expect(
      posted.find((call) => call.url.endsWith("/endpoints/"))?.body,
    ).toMatchObject({
      target_id: target.id,
      method: "GET",
      host: "app.example.local",
      path: "/admin",
    });
    fetchMock.mockRestore();
  });

  it("captures, verifies, and lists evidence with integrity metadata", async () => {
    const posted: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/targets/") {
          return jsonResponse(page([target]));
        }
        if (url.startsWith("/api/engagements/acme-web/evidence/")) {
          if (url.endsWith("/verify/")) {
            return jsonResponse({
              valid: true,
              expected_sha256: artifact.sha256,
              actual_sha256: artifact.sha256,
              expected_size: artifact.size_bytes,
              actual_size: artifact.size_bytes,
              reason: "",
              checked_at: "2026-12-19T10:40:00Z",
              last_verified_at: "2026-12-19T10:40:00Z",
            });
          }
          if (url === "/api/engagements/acme-web/evidence/" && method === "GET") {
            return jsonResponse(page([artifact]));
          }
          if (
            url ===
              `/api/engagements/acme-web/evidence/${artifact.id}/content/` &&
            method === "GET"
          ) {
            return new Response(
              '{"status_code":200,"title":"OWASP Juice Shop"}',
              {
                status: 200,
                headers: { "Content-Type": "text/plain; charset=utf-8" },
              },
            );
          }
          if (method === "POST") {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push({ url, body });
            return jsonResponse(artifact, 201);
          }
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/evidence",
    });

    expect(await screen.findByText(artifact.sha256)).toBeInTheDocument();
    expect(screen.getAllByText("HTTP_RESPONSE").length).toBeGreaterThan(0);
    await waitFor(() =>
      expect(
        screen.getAllByRole("option", { name: "DOMAIN:app.example.local" })
          .length,
      ).toBeGreaterThan(0),
    );

    fireEvent.click(screen.getByRole("button", { name: "Verify integrity" }));
    expect(
      await screen.findByText(/Integrity verified/),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "View content" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Evidence content",
    });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    const viewer = await screen.findByText(
      /"status_code":\s*200/,
      { selector: "pre" },
    );
    expect(viewer).toHaveTextContent('"status_code": 200');
    expect(viewer).toHaveTextContent('"title": "OWASP Juice Shop"');
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Evidence content" }),
      ).not.toBeInTheDocument(),
    );

    fireEvent.change(screen.getByLabelText("Evidence content"), {
      target: { value: "GET /admin HTTP/1.1 200 OK" },
    });
    fireEvent.change(screen.getByLabelText("Target"), {
      target: { value: target.id },
    });
    fireEvent.click(screen.getByRole("button", { name: "Capture evidence" }));
    await waitFor(() => expect(posted.length).toBe(1));
    expect(posted[0].body).toMatchObject({
      text: "GET /admin HTTP/1.1 200 OK",
      artifact_type: "LOG",
      classification: "INTERNAL",
      target_id: target.id,
    });
    fetchMock.mockRestore();
  });

  it("supports evidence review, redaction, legal hold, purge, and audited original access", async () => {
    const redactedArtifact = {
      ...artifact,
      scan_status: "FLAGGED",
      requires_review: true,
      open_finding_count: 1,
      legal_hold: false,
      retention_expires_at: "2027-01-01T00:00:00Z",
      export_safe: false,
      scan_findings: [
        {
          id: "finding-secret-1",
          artifact: artifact.id,
          category: "SECRET",
          rule_name: "AUTHORIZATION_HEADER",
          severity: "CRITICAL",
          status: "OPEN",
          preview: "[masked:30 chars]",
          match_sha256: "d".repeat(64),
          suggested_replacement: "[REDACTED:AUTHORIZATION]",
          line_number: null,
          review_note: "",
          reviewed_by: null,
          reviewed_at: null,
          created_at: "2026-12-19T10:10:00Z",
          updated_at: "2026-12-19T10:10:00Z",
        },
      ],
    };
    const posted: Array<{ url: string; body: Record<string, unknown> }> = [];
    const requestedUrls: string[] = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        requestedUrls.push(url);
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/targets/") {
          return jsonResponse(page([target]));
        }
        if (url.startsWith("/api/engagements/acme-web/evidence/")) {
          if (url.startsWith("/api/engagements/acme-web/evidence/?")) {
            return jsonResponse(page([redactedArtifact]));
          }
          if (url.endsWith(`/evidence/${artifact.id}/redact/`) && method === "POST") {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push({ url, body });
            return jsonResponse(
              {
                ...redactedArtifact,
                id: "derivative-1",
                redaction_status: "REDACTED",
                derived_from: artifact.id,
                scan_status: "CLEAN",
                requires_review: false,
              },
              201,
            );
          }
          if (url.endsWith(`/evidence/${artifact.id}/review/`) && method === "POST") {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push({ url, body });
            return jsonResponse({ ...redactedArtifact, requires_review: false });
          }
          if (url.endsWith("/evidence/legal-holds/") && method === "POST") {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push({ url, body });
            return jsonResponse(
              {
                id: "hold-1",
                engagement: "engagement-1",
                artifact: artifact.id,
                reason: body.reason,
                reference: "",
                active: true,
                placed_by: "lead",
                placed_by_name: "lead",
                placed_at: "2026-12-19T10:15:00Z",
                released_by: null,
                released_by_name: "",
                released_at: null,
                release_reason: "",
              },
              201,
            );
          }
          if (url.endsWith(`/evidence/${artifact.id}/purge/`) && method === "POST") {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push({ url, body });
            return jsonResponse({ approval_id: "approval-purge-1" });
          }
          if (
            url.includes(`/evidence/${artifact.id}/content/`) &&
            method === "GET"
          ) {
            return new Response(
              url.includes("original=true") ? "raw-original-secret" : "redacted preview",
              { status: 200, headers: { "Content-Type": "text/plain" } },
            );
          }
          if (url === "/api/engagements/acme-web/evidence/" && method === "GET") {
            return jsonResponse(page([redactedArtifact]));
          }
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    const createObjectURL = vi.fn(() => "blob:evidence");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      value: createObjectURL,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      value: revokeObjectURL,
    });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/evidence",
    });

    expect(await screen.findByText(redactedArtifact.sha256)).toBeInTheDocument();
    const currentItem = () =>
      screen.getByText(redactedArtifact.sha256).closest("li") as HTMLElement;
    expect(within(currentItem()).getByText("NEEDS_REVIEW")).toBeInTheDocument();
    expect(within(currentItem()).getByText("FLAGGED")).toBeInTheDocument();
    expect(screen.queryByText("raw-original-secret")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("checkbox", { name: /Needs sensitive-data review/i }));
    await waitFor(() =>
      expect(
        requestedUrls.some((url) =>
          url.includes("/evidence/?requires_review=true"),
        ),
      ).toBe(true),
    );

    await screen.findByText(redactedArtifact.sha256);
    fireEvent.click(
      within(currentItem()).getByRole("button", {
        name: "Create redacted derivative",
      }),
    );
    expect(
      await screen.findByText("Created redacted derivative derivative-1."),
    ).toBeInTheDocument();

    fireEvent.click(
      within(currentItem()).getByRole("button", { name: "Acknowledge findings" }),
    );
    expect(
      await screen.findByText("Sensitive-data findings acknowledged."),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Legal hold reason"), {
      target: { value: "Matter preservation hold" },
    });
    fireEvent.click(
      within(currentItem()).getByRole("button", { name: "Place legal hold" }),
    );
    expect(
      await screen.findByText("Legal hold hold-1 placed; purge is blocked."),
    ).toBeInTheDocument();
    expect(posted.find((call) => call.url.endsWith("/legal-holds/"))?.body).toMatchObject({
      artifact_id: artifact.id,
      reason: "Matter preservation hold",
    });

    fireEvent.change(screen.getByLabelText("Purge reason"), {
      target: { value: "Retention elapsed for sensitive data." },
    });
    fireEvent.click(
      within(currentItem()).getByRole("button", { name: "Request purge" }),
    );
    expect(
      await screen.findByText("Purge requires approval approval-purge-1."),
    ).toBeInTheDocument();

    // Original access requires an explicit reason before any request is sent.
    const requestCountBefore = requestedUrls.length;
    fireEvent.click(
      within(currentItem()).getByRole("button", { name: "Access original" }),
    );
    expect(
      await screen.findByText("Enter a reason before accessing original evidence."),
    ).toBeInTheDocument();
    expect(requestedUrls.length).toBe(requestCountBefore);

    fireEvent.change(screen.getByLabelText("Original access reason"), {
      target: { value: "Incident response review" },
    });
    fireEvent.click(
      within(currentItem()).getByRole("button", { name: "Access original" }),
    );
    expect(
      await screen.findByText("Original evidence access recorded in the audit trail."),
    ).toBeInTheDocument();
    const originalRequest = requestedUrls.find((url) => url.includes("original=true"));
    expect(originalRequest).toContain(artifact.id);
    expect(originalRequest).toContain("reason=Incident");
    expect(screen.queryByText("raw-original-secret")).not.toBeInTheDocument();

    clickSpy.mockRestore();
    fetchMock.mockRestore();
  });

  it("names the tool that created a tool-output artifact next to its type", async () => {
    const toolArtifact = {
      ...artifact,
      id: "99999999-9999-4999-8999-999999999999",
      artifact_type: "TOOL_OUTPUT",
      media_type: "text/plain; charset=utf-8",
      sha256: "e".repeat(64),
      classification: "INTERNAL",
      capture_source: "TOOL",
      tool_id: "httpx",
      tool_version: "1.4.0",
      provenance: { capture: "tool_execution", stream: "stdout" },
    };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/targets/") {
          return jsonResponse(page([target]));
        }
        if (
          url === "/api/engagements/acme-web/evidence/" &&
          method === "GET"
        ) {
          return jsonResponse(page([toolArtifact]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/evidence",
    });

    expect(await screen.findByText(toolArtifact.sha256)).toBeInTheDocument();
    const item = screen.getByText(toolArtifact.sha256).closest("li");
    expect(item).not.toBeNull();
    const type = within(item as HTMLElement).getByText("TOOL_OUTPUT");
    expect(type).toHaveTextContent("TOOL_OUTPUT");
    expect(type.nextElementSibling).toHaveTextContent("httpx");
    expect(
      within(item as HTMLElement).getByText(
        "Target: App (DOMAIN:app.example.local)",
      ),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });

  it("reports findings and records validated transitions and challenges", async () => {
    const posted: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/targets/") {
          return jsonResponse(page([target]));
        }
        if (url === "/api/engagements/acme-web/endpoints/") {
          return jsonResponse(page([endpoint]));
        }
        if (url.startsWith("/api/engagements/acme-web/findings/")) {
          if (method === "GET") {
            return jsonResponse(page([finding]));
          }
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posted.push({ url, body });
          if (url.endsWith("/transition/")) {
            return jsonResponse({ ...finding, status: "TRIAGE" });
          }
          if (url.endsWith("/challenges/")) {
            return jsonResponse({ ...finding.challenges[0], id: "c2" }, 201);
          }
          if (url.includes("/resolve/")) {
            return jsonResponse({ ...finding.challenges[0], status: "RESOLVED" });
          }
          return jsonResponse(finding, 201);
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/findings",
    });

    expect(
      await screen.findByRole("heading", { name: "SQL injection in search" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Requires a second reproduction.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "Exposed admin panel" },
    });
    fireEvent.change(screen.getByLabelText("Severity"), {
      target: { value: "CRITICAL" },
    });
    fireEvent.change(screen.getByLabelText("Confidence"), {
      target: { value: "LOW" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create finding" }));
    await waitFor(() =>
      expect(posted.some((call) => call.url.endsWith("/findings/"))).toBe(true),
    );
    expect(posted.find((call) => call.url.endsWith("/findings/"))?.body).toMatchObject({
      title: "Exposed admin panel",
      severity: "CRITICAL",
      confidence: "LOW",
    });

    fireEvent.change(screen.getByLabelText("Transition rationale"), {
      target: { value: "Moved to triage for review." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Transition" }));
    await waitFor(() =>
      expect(posted.some((call) => call.url.endsWith("/transition/"))).toBe(true),
    );
    expect(
      posted.find((call) => call.url.endsWith("/transition/"))?.body,
    ).toMatchObject({ status: "TRIAGE", rationale: "Moved to triage for review." });

    fireEvent.change(screen.getByLabelText("Challenge or evidence request"), {
      target: { value: "Capture the raw response." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add challenge" }));
    await waitFor(() =>
      expect(posted.some((call) => call.url.endsWith("/challenges/"))).toBe(true),
    );
    expect(
      posted.find((call) => call.url.endsWith("/challenges/"))?.body,
    ).toMatchObject({
      kind: "CHALLENGE",
      message: "Capture the raw response.",
    });
    fetchMock.mockRestore();
  });

  it("requests and decides action-bound approvals", async () => {
    const posted: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/approvals/") {
          if (method === "GET") {
            return jsonResponse(page([approval]));
          }
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posted.push({ url, body });
          return jsonResponse({ ...approval, id: "new-approval" }, 201);
        }
        if (url.endsWith("/decide/")) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posted.push({ url, body });
          return jsonResponse({
            ...approval,
            status: body.decision === "APPROVED" ? "APPROVED" : "DENIED",
            decision: {
              id: "d1",
              decision: body.decision,
              actor: "lead",
              rationale: body.rationale,
              constraints: {},
              created_at: "2026-12-19T10:35:00Z",
            },
          });
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/approvals",
    });

    expect(
      await screen.findByText("Probe the authorized target."),
    ).toBeInTheDocument();
    expect(screen.getByText(/Action fingerprint/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Targets"), {
      target: { value: "https://app.example.local" },
    });
    fireEvent.change(screen.getByLabelText("Rationale"), {
      target: { value: "Need human approval to run intrusive probe." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Request approval" }));
    await waitFor(() => expect(posted.length).toBe(1));
    expect(posted[0].body).toMatchObject({
      tool_id: "httpx",
      targets: ["https://app.example.local"],
      rationale: "Need human approval to run intrusive probe.",
    });

    fireEvent.change(screen.getByLabelText("Decision rationale"), {
      target: { value: "Authorized for the exact target." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(posted.length).toBe(2));
    expect(posted[1]).toMatchObject({
      url: `/api/engagements/acme-web/approvals/${approval.id}/decide/`,
      body: {
        decision: "APPROVED",
        rationale: "Authorized for the exact target.",
      },
    });
    fetchMock.mockRestore();
  });
});
