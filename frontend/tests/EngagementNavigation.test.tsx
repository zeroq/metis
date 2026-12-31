import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
} from "./testUtils";

const engagement = {
  id: "11111111-1111-1111-1111-111111111111",
  slug: "acme-web",
  name: "Acme Web",
  description: "Authorized web assessment.",
  status: "ACTIVE",
  allowed_tools: ["httpx"],
  execution_policy: {
    allowed_kinds: ["cli", "mcp_stdio", "mcp_http"],
    max_timeout_seconds: 30,
    max_output_bytes: 2048,
    max_arguments: 7,
    max_targets: 50,
    max_memory_mb: 512,
    max_cpus: 2,
    require_isolation: false,
  },
  autonomy_policy: {
    require_scope_expansion_approval: true,
    require_intrusive_action_approval: true,
    require_report_release_approval: false,
  },
  git_commit_hash: "a".repeat(40),
  created_by: "lead",
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:30:00Z",
};

const failedTask = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  title: "Initial reconnaissance for 10.0.0.0/24",
  description: "Probe approved scope.",
  status: "FAILED",
  priority: "HIGH",
  owner: null,
  assigned_agent: "recon-agent",
  provider: "",
  model: "",
  scope: "10.0.0.0/24",
  metadata: {},
  failure_reason: "Provider error: recon provider authentication failed",
  depends_on: [],
  created_by: "lead",
  created_at: "2026-12-19T10:10:00Z",
  updated_at: "2026-12-19T10:12:00Z",
};

const failedRun = {
  id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  engagement_id: engagement.id,
  task_id: failedTask.id,
  task_title: failedTask.title,
  agent_id: "recon-agent",
  agent_version: "1.0.0",
  agent_commit_hash: "a".repeat(40),
  agent_role: "recon",
  provider: "openrouter",
  model: "openai/gpt-4o-mini",
  status: "FAILED",
  attempt_number: 1,
  worker_id: "worker-1",
  correlation_id: "corr-recon",
  metadata: {},
  output: {},
  usage: {},
  prompt_tokens: 0,
  completion_tokens: 0,
  total_tokens: 0,
  estimated_cost_usd: "0.000000",
  latency_ms: 10,
  metrics: {},
  stream_text: "",
  error_message: "Provider error: recon provider authentication failed",
  lease_expires_at: null,
  started_at: "2026-12-19T10:10:00Z",
  finished_at: "2026-12-19T10:11:00Z",
  created_at: "2026-12-19T10:10:00Z",
  updated_at: "2026-12-19T10:11:00Z",
  timeline: [],
  knowledge_used: [],
  can_cancel: false,
  can_requeue: true,
};

const scopeRule = {
  id: "22222222-2222-2222-2222-222222222222",
  rule_type: "ALLOW",
  target_kind: "CIDR",
  pattern: "10.0.0.0/24",
  notes: "Lab range",
  added_by: "lead",
  created_at: "2026-12-19T10:05:00Z",
};

const secondScopeRule = {
  ...scopeRule,
  id: "33333333-3333-3333-3333-333333333333",
  rule_type: "EXCLUDE",
  pattern: "10.0.0.5",
};

const emptyReconExpansion = {
  schema_version: 1,
  generated_at: "2026-12-24T10:00:00Z",
  counts: { READY: 0, PENDING_APPROVAL: 0, EXPANDED: 0, REJECTED: 0 },
  total: 0,
  rules: [],
  candidates: [],
};

const emptyAssessmentCoverage = {
  schema_version: 1,
  engagement: "acme-web",
  evaluated_at: "2026-12-30T10:00:00Z",
  completion_policy: {},
  scope: { approved_units: 1, status: "COVERED", units: [] },
  targets: { total: 0, processed: 0, items: [] },
  endpoints: { total: 0, covered: 0, skipped: 0, unresolved: [], items: [] },
  endpoint_classes: {},
  auth_contexts: {},
  categories: {},
  findings: {
    total: 0,
    confirmed: [],
    unresolved: [],
    by_status: {},
    open_challenges: [],
  },
  pocs: { settled: 0, items: [] },
  unresolved_evidence_questions: [],
  pending_attention: { human_attention: [], gates: [] },
  completion: {
    is_complete: false,
    can_complete: true,
    eligible: true,
    auto_complete: false,
    blocking_reasons: [],
    blocking_items: [],
    criteria: {},
  },
  stats: {},
};

function page<T>(results: T[], extra: Record<string, unknown> = {}) {
  return {
    count: results.length,
    next: null,
    previous: null,
    results,
    ...extra,
  };
}

function installFetchMock() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url === "/api/auth/session/") {
      return jsonResponse(authenticatedSession);
    }
    if (url === "/api/engagements/acme-web/" && method === "GET") {
      return jsonResponse(engagement);
    }
    if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
      return jsonResponse(page([scopeRule], { count: 1 }));
    }
    if (url === "/api/engagements/acme-web/recon/expansion/") {
      return jsonResponse(emptyReconExpansion);
    }
    if (url.startsWith("/api/engagements/acme-web/audit-events/")) {
      return jsonResponse(page([]));
    }
    if (url.startsWith("/api/engagements/acme-web/events/")) {
      return jsonResponse(page([]));
    }
    if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
      return jsonResponse(page([failedTask]));
    }
    if (url === `/api/engagements/acme-web/tasks/${failedTask.id}/`) {
      return jsonResponse(failedTask);
    }
    if (url.startsWith("/api/engagements/acme-web/agent-runs/")) {
      return jsonResponse(page([failedRun]));
    }
    throw new Error(`Unexpected fetch: ${method} ${url}`);
  });
}

describe("engagement navigation, scope entries, and agent status", () => {
  it("shows left engagement navigation and all agent statuses with recon failure reason", async () => {
    const fetchMock = installFetchMock();
    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web" });

    const nav = await screen.findByRole("navigation", {
      name: "Engagement navigation",
    });
    expect(within(nav).getByRole("link", { name: "Overview" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(
      within(nav).getByRole("link", { name: "Scope entries" }),
    ).toHaveAttribute("href", "/engagements/acme-web/scope");
    expect(within(nav).getByRole("link", { name: "Findings" })).toHaveAttribute(
      "href",
      "/engagements/acme-web/findings",
    );
    expect(within(nav).getByRole("link", { name: "Audit" })).toHaveAttribute(
      "href",
      "/engagements/acme-web/audit",
    );

    const statusList = await screen.findByRole("list", {
      name: "Agent statuses",
    });
    for (const label of [
      "Recon",
      "Web testing",
      "API testing",
      "Validation",
      "Reviewer",
      "Report writer",
    ]) {
      expect(within(statusList).getByText(label)).toBeInTheDocument();
    }
    expect(within(statusList).getByText("Failed")).toBeInTheDocument();
    expect(
      within(statusList).getByText(
        "Provider error: recon provider authentication failed",
      ),
    ).toBeInTheDocument();

    // The compact task board also exposes the failure reason (#60).
    expect(
      await screen.findAllByText(
        "Provider error: recon provider authentication failed",
      ),
    ).toHaveLength(2);

    fireEvent.click(
      screen.getByRole("link", {
        name: "Initial reconnaissance for 10.0.0.0/24",
      }),
    );
    expect(
      await screen.findByRole("alert"),
    ).toHaveTextContent(
      "Agent failure reason: Provider error: recon provider authentication failed",
    );
    fetchMock.mockRestore();
  });

  it("paginates individual scope entries on the dedicated scope page", async () => {
    const requests: string[] = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/") {
          return jsonResponse(engagement);
        }
        if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
          requests.push(url);
          if (url.includes("page=2")) {
            return jsonResponse(
              page([secondScopeRule], {
                count: 2,
                previous: "/api/engagements/acme-web/scope-rules/?page=1",
              }),
            );
          }
          return jsonResponse(
            page([scopeRule], {
              count: 2,
              next: "/api/engagements/acme-web/scope-rules/?page=2",
            }),
          );
        }
        if (url === "/api/engagements/acme-web/recon/expansion/") {
          return jsonResponse(emptyReconExpansion);
        }
        if (url === "/api/engagements/acme-web/assessment/coverage/") {
          return jsonResponse(emptyAssessmentCoverage);
        }
        if (url.startsWith("/api/engagements/acme-web/audit-events/")) {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/events/")) {
          return jsonResponse(page([]));
        }
        if (url === "/api/engagements/acme-web/tasks/") {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/agent-runs/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/scope",
    });

    expect(
      await screen.findByRole("heading", { name: "Scope entries" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("10.0.0.0/24")).toBeInTheDocument();
    expect(screen.queryByText("10.0.0.5")).not.toBeInTheDocument();

    const pagination = screen.getByRole("navigation", {
      name: "Scope entries pagination",
    });
    fireEvent.click(within(pagination).getByRole("button", { name: "Next" }));

    expect(await screen.findByText("10.0.0.5")).toBeInTheDocument();
    await waitFor(() => {
      expect(requests.some((url) => url.includes("page=2"))).toBe(true);
    });
    const secondPagePagination = screen.getByRole("navigation", {
      name: "Scope entries pagination",
    });
    expect(
      within(secondPagePagination).getByRole("button", { name: "Next" }),
    ).toBeDisabled();
    expect(
      within(secondPagePagination).getByRole("button", { name: "Previous" }),
    ).not.toBeDisabled();
    fetchMock.mockRestore();
  });
});
