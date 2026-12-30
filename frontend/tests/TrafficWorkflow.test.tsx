import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
} from "./testUtils";

function page<T>(results: T[]) {
  return { count: results.length, next: null, previous: null, results };
}

const exchange = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  engagement: "11111111-1111-1111-1111-111111111111",
  source: "PROXY",
  method: "POST",
  url: "https://app.example.local/login",
  scheme: "https",
  host: "app.example.local",
  port: 443,
  path: "/login",
  query: "",
  status_code: 200,
  reason_phrase: "OK",
  request_headers: {
    Authorization: "[REDACTED]",
    "Content-Type": "application/json",
  },
  response_headers: { "Content-Type": "application/json" },
  request_media_type: "application/json",
  response_media_type: "application/json",
  request_size: 21,
  response_size: 32,
  duration_ms: 18,
  request_evidence: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  response_evidence: "cccccccc-cccc-cccc-cccc-cccccccccccc",
  request_evidence_purged: false,
  response_evidence_purged: false,
  tool_invocation: "dddddddd-dddd-dddd-dddd-dddddddddddd",
  tool_id: "mcp.fetch",
  tool_version: "1.2.0",
  agent_run_id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
  task_id: "ffffffff-ffff-ffff-ffff-ffffffffffff",
  target: null,
  endpoint: null,
  correlation_id: "abababab-abab-abab-abab-abababababab",
  metadata: {},
  capture_error: "",
  bindings: [] as Array<Record<string, unknown>>,
  captured_at: "2026-12-30T10:00:00Z",
};

const finding = {
  id: "77777777-7777-7777-7777-777777777777",
  title: "Broken login throttling",
  status: "VALIDATING",
};

const binding = {
  id: "99999999-9999-9999-9999-999999999999",
  exchange: exchange.id,
  finding: finding.id,
  finding_title: finding.title,
  role: "PRIMARY",
  note: "Exact login exchange.",
  bound_by: "lead",
  bound_by_name: "lead",
  created_at: "2026-12-30T10:05:00Z",
  updated_at: "2026-12-30T10:05:00Z",
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Traffic browser workflow", () => {
  it("searches exchanges, previews safe response content, and binds proof to a finding", async () => {
    let bound = false;
    const seenTrafficUrls: string[] = [];
    const postedBodies: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/auth/session/") {
        return jsonResponse(authenticatedSession);
      }
      if (url.startsWith("/api/engagements/acme-web/traffic/?")) {
        seenTrafficUrls.push(url);
        return jsonResponse(page([{ ...exchange, bindings: bound ? [binding] : [] }]));
      }
      if (url === "/api/engagements/acme-web/traffic/") {
        seenTrafficUrls.push(url);
        return jsonResponse(page([{ ...exchange, bindings: bound ? [binding] : [] }]));
      }
      if (url === `/api/engagements/acme-web/traffic/${exchange.id}/`) {
        return jsonResponse({ ...exchange, bindings: bound ? [binding] : [] });
      }
      if (url === `/api/engagements/acme-web/traffic/${exchange.id}/bind/` && method === "POST") {
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        postedBodies.push(body);
        bound = true;
        return jsonResponse(binding);
      }
      if (url.startsWith(`/api/engagements/acme-web/evidence/${exchange.response_evidence}/content/`)) {
        return new Response("policy-safe body preview", {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      if (url === "/api/engagements/acme-web/findings/") {
        return jsonResponse(page([finding]));
      }
      return jsonResponse({ detail: `Unexpected ${method} ${url}` }, 404);
    });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/traffic",
    });

    expect(
      await screen.findByRole("heading", { name: "HTTP traffic" }),
    ).toBeTruthy();
    expect(await screen.findByText(/\[REDACTED\]/)).toBeTruthy();
    expect(await screen.findByText("policy-safe body preview")).toBeTruthy();
    expect(screen.getByText("Agent run / tool invocation")).toBeTruthy();
    expect(screen.getByText(exchange.tool_invocation)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Search URL or path"), {
      target: { value: "login" },
    });
    await waitFor(() =>
      expect(seenTrafficUrls.some((url) => url.includes("search=login"))).toBe(
        true,
      ),
    );

    fireEvent.change(await screen.findByLabelText("Finding"), {
      target: { value: finding.id },
    });
    fireEvent.change(screen.getByLabelText("Binding role"), {
      target: { value: "PRIMARY" },
    });
    fireEvent.change(screen.getByLabelText("Binding note"), {
      target: { value: "Exact login exchange." },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Bind exchange to finding" }),
    );

    await waitFor(() =>
      expect(postedBodies).toEqual([
        {
          finding_id: finding.id,
          role: "PRIMARY",
          note: "Exact login exchange.",
        },
      ]),
    );
    expect(
      await screen.findAllByText("Broken login throttling"),
    ).not.toHaveLength(0);
    expect(await screen.findByText("Search URL or path")).toBeTruthy();
  });
});
