import { fireEvent, screen, waitFor } from "@testing-library/react";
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
    allowed_kinds: ["cli"],
    max_timeout_seconds: 30,
    max_output_bytes: 2048,
    max_arguments: 7,
    max_targets: 50,
    max_memory_mb: 512,
    max_cpus: 2,
    require_isolation: false,
  },
  git_commit_hash: "a".repeat(40),
  created_by: "lead",
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:30:00Z",
};

const queuedTask = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  title: "Enumerate API routes",
  description: "Collect routes from the staging API.",
  status: "QUEUED",
  priority: "HIGH",
  owner: "operator",
  assigned_agent: "api-agent",
  scope: "api.example.local",
  depends_on: [],
  created_by: "lead",
  created_at: "2026-12-19T10:10:00Z",
  updated_at: "2026-12-19T10:10:00Z",
};

const activityEvent = {
  id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  event_type: "task.created",
  schema_version: 1,
  actor: "lead",
  payload: { summary: "Created task 'Enumerate API routes'." },
  correlation_id: "corr-123",
  task_id: queuedTask.id,
  finding_id: null,
  agent_run_id: null,
  created_at: "2026-12-19T10:10:00Z",
};

function page<T>(results: T[]) {
  return { count: results.length, next: null, previous: null, results };
}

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

function mockDetailFetch(options: { tasks?: typeof queuedTask[]; events?: typeof activityEvent[] } = {}) {
  const tasks = options.tasks ?? [queuedTask];
  const events = options.events ?? [activityEvent];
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
      return jsonResponse(page([]));
    }
    if (url.startsWith("/api/engagements/acme-web/audit-events/")) {
      return jsonResponse(page([]));
    }
    if (url.startsWith("/api/engagements/acme-web/events/")) {
      return jsonResponse(page(events));
    }
    if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
      return jsonResponse(page(tasks));
    }
    if (url === "/api/engagements/acme-web/tasks/" && method === "POST") {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return jsonResponse(
        {
          ...queuedTask,
          id: "cccccccc-cccc-cccc-cccc-cccccccccccc",
          title: String(body.title),
          description: String(body.description ?? ""),
          assigned_agent: String(body.assigned_agent ?? ""),
          scope: String(body.scope ?? ""),
          priority: body.priority,
          owner: body.owner,
        },
        201,
      );
    }
    throw new Error(`Unexpected fetch: ${method} ${url}`);
  });
}

describe("Phase 2 collaboration UI", () => {
  it("shows the activity stream, whiteboard, and task board on the engagement page", async () => {
    const fetchMock = mockDetailFetch();
    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web" });

    expect(
      await screen.findByRole("heading", { name: "Live activity stream" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("Created task 'Enumerate API routes'."),
    ).toBeInTheDocument();
    expect(
      await screen.findByText(/correlation corr-123/),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("region", { name: "Queued" }),
    ).toHaveTextContent("Queued (1)");
    expect(
      screen.getByRole("link", { name: "Enumerate API routes" }),
    ).toHaveAttribute(
      "href",
      `/engagements/acme-web/tasks/${queuedTask.id}`,
    );
    fetchMock.mockRestore();
  });

  it("creates a task from the task board", async () => {
    let posted: Record<string, unknown> | null = null;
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
          return jsonResponse(page([]));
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
        if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
          return jsonResponse(page([]));
        }
        if (url === "/api/engagements/acme-web/tasks/" && method === "POST") {
          posted = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            { ...queuedTask, title: String(posted.title), status: "QUEUED" },
            201,
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web" });

    fireEvent.click(await screen.findByRole("button", { name: "New task" }));
    fireEvent.change(screen.getByLabelText("Task title"), {
      target: { value: "Validate upload endpoint" },
    });
    fireEvent.change(screen.getByLabelText("Task priority"), {
      target: { value: "CRITICAL" },
    });
    fireEvent.change(screen.getByLabelText("Task assigned agent"), {
      target: { value: "web-agent" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create task" }));

    await waitFor(() => {
      expect(posted).toMatchObject({
        title: "Validate upload endpoint",
        priority: "CRITICAL",
        assigned_agent: "web-agent",
        owner: null,
      });
    });
    fetchMock.mockRestore();
  });

  it("updates a task with a rationale on the task detail page", async () => {
    let patched: Record<string, unknown> | null = null;
    let current = { ...queuedTask };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (
          url === `/api/engagements/acme-web/tasks/${queuedTask.id}/` &&
          method === "GET"
        ) {
          return jsonResponse(current);
        }
        if (
          url === `/api/engagements/acme-web/tasks/${queuedTask.id}/` &&
          method === "PATCH"
        ) {
          patched = JSON.parse(String(init?.body)) as Record<string, unknown>;
          current = {
            ...current,
            status: String(patched.status),
            title: String(patched.title),
          };
          return jsonResponse(current);
        }
        if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
          return jsonResponse(page([current]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: `/engagements/acme-web/tasks/${queuedTask.id}`,
    });

    const statusSelect = await screen.findByLabelText("Status");
    fireEvent.change(statusSelect, { target: { value: "CLAIMED" } });
    fireEvent.change(screen.getByLabelText("Rationale (audit trail)"), {
      target: { value: "Assigned to operator for triage." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save task" }));

    await waitFor(() => {
      expect(patched).toMatchObject({
        status: "CLAIMED",
        rationale: "Assigned to operator for triage.",
      });
    });
    fetchMock.mockRestore();
  });

  it("re-runs a failed task from the task board and detail page", async () => {
    const failedTask = {
      ...queuedTask,
      id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
      title: "Failing recon task",
      status: "FAILED",
      failure_reason: "Provider timeout.",
      attempt_count: 2,
    };
    let boardStatus = "FAILED";
    let detailStatus = "FAILED";
    const rerunBodies: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/" && method === "GET") {
          return jsonResponse(engagement);
        }
        if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
          return jsonResponse(page([]));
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
        if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
          return jsonResponse(
            page([{ ...failedTask, status: boardStatus }]),
          );
        }
        if (
          url === `/api/engagements/acme-web/tasks/${failedTask.id}/` &&
          method === "GET"
        ) {
          return jsonResponse({ ...failedTask, status: detailStatus });
        }
        if (
          url === `/api/engagements/acme-web/tasks/${failedTask.id}/rerun/` &&
          method === "POST"
        ) {
          const body = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          rerunBodies.push({ url, body });
          boardStatus = "QUEUED";
          detailStatus = "QUEUED";
          return jsonResponse({ ...failedTask, status: "QUEUED" });
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web" });
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Re-run task Failing recon task",
      }),
    );
    await waitFor(() => {
      expect(rerunBodies).toEqual([
        {
          url: `/api/engagements/acme-web/tasks/${failedTask.id}/rerun/`,
          body: { rationale: "Re-run requested from task board." },
        },
      ]);
    });
    fetchMock.mockRestore();
  });

  it("re-runs a failed task from the task detail page with rationale", async () => {
    const failedTask = {
      ...queuedTask,
      status: "FAILED",
      failure_reason: "Provider timeout.",
    };
    let status = "FAILED";
    let rerunBody: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (
          url === `/api/engagements/acme-web/tasks/${queuedTask.id}/` &&
          method === "GET"
        ) {
          return jsonResponse({ ...failedTask, status });
        }
        if (
          url === `/api/engagements/acme-web/tasks/${queuedTask.id}/rerun/` &&
          method === "POST"
        ) {
          rerunBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          status = "QUEUED";
          return jsonResponse({ ...failedTask, status: "QUEUED" });
        }
        if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
          return jsonResponse(page([{ ...failedTask, status }]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: `/engagements/acme-web/tasks/${queuedTask.id}`,
    });

    fireEvent.change(
      await screen.findByLabelText("Rationale (audit trail)"),
      { target: { value: "Retry after provider recovered." } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Re-run task" }));
    await waitFor(() => {
      expect(rerunBody).toEqual({ rationale: "Retry after provider recovered." });
    });
    fetchMock.mockRestore();
  });

  it("submits selected provider and model when creating a task", async () => {
    let posted: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/" && method === "GET") {
          return jsonResponse(engagement);
        }
        if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
          return jsonResponse(page([]));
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
        if (url === "/api/engagements/acme-web/tasks/" && method === "GET") {
          return jsonResponse(page([]));
        }
        if (url === "/api/engagements/acme-web/tasks/" && method === "POST") {
          posted = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              ...queuedTask,
              title: String(posted.title),
              provider: String(posted.provider ?? ""),
              model: String(posted.model ?? ""),
              status: "QUEUED",
            },
            201,
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web" });

    fireEvent.click(await screen.findByRole("button", { name: "New task" }));
    fireEvent.change(screen.getByLabelText("Task title"), {
      target: { value: "Probe Juice Shop" },
    });
    fireEvent.change(screen.getByLabelText("Provider"), {
      target: { value: "openrouter" },
    });
    fireEvent.change(screen.getByLabelText("Model"), {
      target: { value: "anthropic/claude-sonnet-4" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create task" }));

    await waitFor(() => {
      expect(posted).toMatchObject({
        title: "Probe Juice Shop",
        provider: "openrouter",
        model: "anthropic/claude-sonnet-4",
      });
    });
    fetchMock.mockRestore();
  });
});
