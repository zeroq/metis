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

const runId = "11111111-1111-1111-1111-111111111115";
const conflictId = "22222222-2222-2222-2222-222222222222";

const baseRun = {
  id: runId,
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  task_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  task_title: "Probe admin route",
  agent_id: "web-testing-agent",
  agent_version: "1.0.0",
  agent_commit_hash: "a".repeat(40),
  agent_role: "web-testing",
  provider: "openrouter",
  model: "openai/gpt-4o-mini",
  status: "RUNNING",
  attempt_number: 1,
  worker_id: "worker-1",
  correlation_id: "corr-run",
  metadata: {},
  output: {},
  usage: { prompt_tokens: 100, completion_tokens: 40 },
  prompt_tokens: 100,
  completion_tokens: 40,
  total_tokens: 140,
  estimated_cost_usd: "0.000039",
  latency_ms: 820,
  metrics: { provider_calls: { total: 2 }, rate_limits: { total: 1 } },
  knowledge_used: [
    {
      id: "sql-injection",
      version: "1.0.0",
      commit_hash: "b".repeat(40),
      path: "knowledge-base/vulnerability-pattern/sql-injection.yaml",
      title: "SQL Injection Pattern",
      category: "vulnerability-pattern",
    },
  ],
  stream_text: "Streaming evidence from admin route...",
  error_message: "",
  lease_expires_at: null,
  started_at: "2026-12-23T10:00:00Z",
  finished_at: null,
  created_at: "2026-12-23T10:00:00Z",
  updated_at: "2026-12-23T10:00:05Z",
  timeline: [
    {
      kind: "event",
      id: "event-1",
      event_type: "agent_run.started",
      timestamp: "2026-12-23T10:00:00Z",
      summary: "Agent run started.",
      data: {},
    },
  ],
  can_cancel: true,
  can_requeue: false,
};

const observability = {
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  run_counts: { RUNNING: 1, COMPLETED: 2 },
  total_runs: 3,
  latency_ms: { average: 820, max: 1200, min: 440, samples: 3 },
  usage: {
    prompt_tokens: 300,
    completion_tokens: 120,
    total_tokens: 420,
    estimated_cost_usd: "0.000117",
    cost_per_token_usd: "0.000000",
  },
  metrics: {
    provider_calls: 5,
    provider_retries: 1,
    rate_limits: 2,
    tool_calls: 3,
    tool_failures: 0,
    errors: 0,
    provider_latency_ms: 2000,
  },
  per_agent: [
    {
      agent_id: "web-testing-agent",
      agent_role: "web-testing",
      run_count: 1,
      completed: 0,
      failed: 0,
      total_tokens: 140,
      estimated_cost_usd: "0.000039",
      provider_calls: 2,
      rate_limits: 1,
    },
  ],
  budget: {
    configured: true,
    budget_id: "budget-1",
    updated_at: "2026-12-23T09:00:00Z",
    token_budget: 1000,
    cost_budget_usd: "1.000000",
    alert_threshold_percent: 80,
    hard_stop: true,
    token_percent: 42,
    cost_percent: 0.01,
    token_exceeded: false,
    cost_exceeded: false,
    token_threshold_reached: false,
    cost_threshold_reached: false,
    exceeded: false,
    threshold_reached: false,
    blocked: false,
    usage: {
      prompt_tokens: 300,
      completion_tokens: 120,
      total_tokens: 420,
      estimated_cost_usd: "0.000117",
    },
    alerts: [
      {
        id: "alert-1",
        engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        budget_id: "budget-1",
        kind: "THRESHOLD",
        message: "Cost usage reached 80% of the configured budget.",
        token_usage: 420,
        cost_usage_usd: "0.800000",
        token_budget: 1000,
        cost_budget_usd: "1.000000",
        created_at: "2026-12-23T10:01:00Z",
      },
    ],
  },
  pricing_configured: true,
};

describe("Agent run observability UI (#29)", () => {
  it("shows live stream, metrics, and cancels a running agent run", async () => {
    let currentRun: typeof baseRun = { ...baseRun };
    let cancelBody: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme/agent-runs/observability/") {
          return jsonResponse(observability);
        }
        if (url === "/api/engagements/acme/agent-budget/") {
          return jsonResponse(observability.budget);
        }
        if (
          url.startsWith("/api/engagements/acme/agent-runs/") &&
          method === "GET"
        ) {
          if (url === `/api/engagements/acme/agent-runs/${runId}/`) {
            return jsonResponse(currentRun);
          }
          return jsonResponse(page([currentRun]));
        }
        if (
          url === `/api/engagements/acme/agent-runs/${runId}/cancel/` &&
          method === "POST"
        ) {
          cancelBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          currentRun = {
            ...currentRun,
            status: "CANCELLED",
            can_cancel: false,
            can_requeue: true,
            error_message: "Cancelled by operator.",
          };
          return jsonResponse(currentRun);
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/agent-runs",
    });

    expect(
      await screen.findByRole("heading", {
        name: "Agent runs & observability",
      }),
    ).toBeInTheDocument();
    expect(await screen.findByText("$0.000117")).toBeInTheDocument();
    expect(await screen.findByText(/rate limits 2/)).toBeInTheDocument();
    expect(
      await screen.findByText("Streaming evidence from admin route..."),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("SQL Injection Pattern"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /knowledge-base\/vulnerability-pattern\/sql-injection\.yaml/,
      ),
    ).toBeInTheDocument();
    expect(
      await screen.findByText(
        /Cost usage reached 80% of the configured budget\./,
      ),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Operator rationale"), {
      target: { value: "Operator stopped duplicate probe." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Cancel run" }));

    await waitFor(() => {
      expect(cancelBody).toMatchObject({
        rationale: "Operator stopped duplicate probe.",
      });
    });
    expect((await screen.findAllByText("CANCELLED")).length).toBeGreaterThan(0);
    fetchMock.mockRestore();
  });

  it("updates the engagement token and cost budget", async () => {
    let putBody: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme/agent-runs/observability/") {
          return jsonResponse(observability);
        }
        if (url === "/api/engagements/acme/agent-budget/" && method === "GET") {
          return jsonResponse(observability.budget);
        }
        if (url === "/api/engagements/acme/agent-budget/" && method === "PUT") {
          putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse({
            ...observability.budget,
            token_budget: 5000,
            cost_budget_usd: "2.500000",
            alert_threshold_percent: 90,
            hard_stop: true,
          });
        }
        if (url === `/api/engagements/acme/agent-runs/${runId}/`) {
          return jsonResponse(baseRun);
        }
        if (
          url.startsWith("/api/engagements/acme/agent-runs/") &&
          method === "GET"
        ) {
          return jsonResponse(page([baseRun]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/agent-runs",
    });

    fireEvent.change(await screen.findByLabelText("Token budget"), {
      target: { value: "5000" },
    });
    fireEvent.change(screen.getByLabelText("Cost budget (USD)"), {
      target: { value: "2.50" },
    });
    fireEvent.change(screen.getByLabelText("Alert threshold (%)"), {
      target: { value: "90" },
    });
    fireEvent.change(screen.getByLabelText("Budget rationale"), {
      target: { value: "Cap autonomous Juice Shop probing." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save budget" }));

    await waitFor(() => {
      expect(putBody).toMatchObject({
        token_budget: 5000,
        cost_budget_usd: "2.50",
        alert_threshold_percent: 90,
        hard_stop: true,
        rationale: "Cap autonomous Juice Shop probing.",
      });
    });
    expect(await screen.findByText("Budget saved.")).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});

const message = {
  id: "33333333-3333-3333-3333-333333333333",
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  task_id: null,
  finding_id: null,
  agent_run_id: null,
  sender_type: "AGENT",
  sender_actor: null,
  sender: "validation-agent",
  recipient_type: "ROLE",
  recipient: "",
  recipient_role: "reviewer",
  thread_id: "thread-1",
  mentions: [],
  parent_message_id: null,
  message_type: "VALIDATION_RESULT",
  schema_version: 1,
  payload: { finding_id: "f-1", result: "CONFIRMED" },
  routes: [
    {
      id: "44444444-4444-4444-4444-444444444444",
      recipient_type: "ROLE",
      recipient: "reviewer",
      status: "DISPATCHED",
      reason: "recipient role",
      task_id: null,
      dispatched_at: "2026-12-23T10:00:00Z",
    },
  ],
  correlation_id: "corr-1",
  created_at: "2026-12-23T10:00:00Z",
};

const route = {
  id: "44444444-4444-4444-4444-444444444444",
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  message_id: message.id,
  recipient_type: "ROLE",
  recipient: "reviewer",
  status: "DISPATCHED",
  reason: "recipient role",
  task_id: null,
  created_at: "2026-12-23T10:00:00Z",
  dispatched_at: "2026-12-23T10:00:00Z",
};

const plan = {
  id: "55555555-5555-5555-5555-555555555555",
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  objective: "Validate upload endpoint",
  status: "ACTIVE",
  idempotency_key: null,
  created_by: "lead",
  metadata: {},
  steps: [
    {
      id: "66666666-6666-6666-6666-666666666666",
      key: "validate",
      title: "Validate finding",
      description: "",
      assigned_agent: "validation-agent",
      depends_on_keys: ["recon"],
      requires_approval: true,
      approval_reason: "Requires reviewer checkpoint",
      task_id: null,
      task_status: null,
      status: "QUEUED",
      metadata: {},
      position: 1,
      created_at: "2026-12-23T10:00:00Z",
      updated_at: "2026-12-23T10:00:00Z",
    },
  ],
  created_at: "2026-12-23T10:00:00Z",
  updated_at: "2026-12-23T10:00:00Z",
};

const conflict = {
  id: conflictId,
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  kind: "VALIDATION_CONFLICT",
  status: "ACKNOWLEDGED",
  dedupe_key: "conflict:key",
  summary: "Agents disagree on finding f-1 validation result.",
  details: { results: ["CONFIRMED", "FALSE_POSITIVE"] },
  finding_id: "77777777-7777-7777-7777-777777777777",
  source_message_id: message.id,
  escalation_approval_id: null,
  resolution: "",
  resolved_by: null,
  resolved_at: null,
  created_at: "2026-12-23T10:05:00Z",
  updated_at: "2026-12-23T10:05:00Z",
};

describe("Collaboration routing, planning, and conflicts UI (#30)", () => {
  it("shows messages, routes, plans, and resolves an escalated conflict", async () => {
    let messageBody: Record<string, unknown> | null = null;
    let resolveBody: Record<string, unknown> | null = null;
    let currentConflict: Record<string, unknown> = { ...conflict };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (
          url.startsWith("/api/engagements/acme/messages/") &&
          method === "GET"
        ) {
          return jsonResponse(page([message]));
        }
        if (url === "/api/engagements/acme/messages/" && method === "POST") {
          messageBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          return jsonResponse(
            {
              ...message,
              id: "88888888-8888-8888-8888-888888888888",
              message_type: "QUESTION",
              recipient_role: "reviewer",
              payload: messageBody.payload,
            },
            201,
          );
        }
        if (url.startsWith("/api/engagements/acme/message-routes/")) {
          return jsonResponse(page([route]));
        }
        if (url.startsWith("/api/engagements/acme/plans/")) {
          return jsonResponse(page([plan]));
        }
        if (
          url.startsWith("/api/engagements/acme/conflicts/") &&
          method === "GET"
        ) {
          return jsonResponse(page([currentConflict]));
        }
        if (
          url === `/api/engagements/acme/conflicts/${conflictId}/resolve/` &&
          method === "POST"
        ) {
          resolveBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          currentConflict = {
            ...currentConflict,
            status: "RESOLVED",
            resolution: String(resolveBody.resolution),
            resolved_by: "lead",
          };
          return jsonResponse(currentConflict);
        }
        if (url.startsWith("/api/engagements/acme/orchestration-decisions/")) {
          return jsonResponse(
            page([
              {
                id: "99999999-9999-9999-9999-999999999999",
                engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                action: "MESSAGE_ROUTED",
                idempotency_key: "message-route:1",
                source_event_id: null,
                task_id: null,
                rationale: "Routed VALIDATION_RESULT to 1 recipient(s).",
                details: {},
                created_at: "2026-12-23T10:00:01Z",
              },
            ]),
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/collaboration",
    });

    expect(
      await screen.findByRole("heading", {
        name: "Collaboration routing & planning",
      }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText(
        "Agents disagree on finding f-1 validation result.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Validate upload endpoint")).toBeInTheDocument();
    expect(screen.getByText("MESSAGE_ROUTED")).toBeInTheDocument();
    expect(screen.getAllByText(/ROLE:reviewer/).length).toBeGreaterThan(0);

    fireEvent.change(screen.getByLabelText("Message type"), {
      target: { value: "QUESTION" },
    });
    fireEvent.change(screen.getByLabelText("Payload (JSON)"), {
      target: { value: '{"question":"Is the upload rate limit in scope?"}' },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));

    await waitFor(() => {
      expect(messageBody).toMatchObject({
        message_type: "QUESTION",
        recipient_type: "ROLE",
        recipient_role: "reviewer",
        payload: { question: "Is the upload rate limit in scope?" },
      });
    });

    fireEvent.change(screen.getByLabelText("Resolution"), {
      target: { value: "Reproduced with captured HTTP response." },
    });
    fireEvent.change(screen.getByLabelText("Resolution rationale"), {
      target: { value: "Evidence reviewed." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Resolve conflict" }));

    await waitFor(() => {
      expect(resolveBody).toMatchObject({
        resolution: "Reproduced with captured HTTP response.",
        status: "RESOLVED",
        rationale: "Evidence reviewed.",
      });
    });
    expect(
      await screen.findByText(/Resolution: Reproduced/),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });

  it("groups normalized observations into one message entry per tool invocation", async () => {
    const observation = (
      id: string,
      toolId: string,
      invocationId: string,
      summary: string,
    ) => ({
      ...message,
      id,
      message_type: "OBSERVATION",
      sender: "recon-agent",
      recipient_type: "BROADCAST",
      recipient: "",
      recipient_role: "",
      thread_id: "",
      routes: [],
      payload: {
        summary,
        provenance: {
          tool_id: toolId,
          tool_version: "1.0.0",
          invocation_id: invocationId,
          parser_version: "1.0.0",
        },
      },
    });
    const messages = [
      observation(
        "11111111-1111-4111-8111-111111111111",
        "nmap",
        "invocation-nmap",
        "Port 22/tcp open on 192.168.178.10",
      ),
      observation(
        "22222222-2222-4222-8222-222222222222",
        "nmap",
        "invocation-nmap",
        "Port 80/tcp open on 192.168.178.10",
      ),
      observation(
        "33333333-3333-4333-8333-333333333333",
        "httpx",
        "invocation-httpx",
        "HTTP 200 https://192.168.178.10",
      ),
    ];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url.startsWith("/api/engagements/acme/messages/")) {
          return jsonResponse(page(messages));
        }
        if (
          url.startsWith("/api/engagements/acme/message-routes/") ||
          url.startsWith("/api/engagements/acme/plans/") ||
          url.startsWith("/api/engagements/acme/conflicts/") ||
          url.startsWith("/api/engagements/acme/orchestration-decisions/")
        ) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/collaboration",
    });

    const portSummary = await screen.findByText(
      "Port 22/tcp open on 192.168.178.10",
    );
    const messagesList = portSummary.closest(
      'ul[aria-label="Collaboration messages"]',
    ) as HTMLElement | null;
    expect(messagesList).not.toBeNull();
    expect(
      within(messagesList as HTMLElement).getByText(
        "Port 22/tcp open on 192.168.178.10",
      ),
    ).toBeInTheDocument();
    expect(
      within(messagesList as HTMLElement).getByText(
        "Port 80/tcp open on 192.168.178.10",
      ),
    ).toBeInTheDocument();
    expect(
      within(messagesList as HTMLElement).getByText(
        "HTTP 200 https://192.168.178.10",
      ),
    ).toBeInTheDocument();
    expect(
      within(messagesList as HTMLElement).getAllByText("OBSERVATION"),
    ).toHaveLength(2);
    expect(
      within(messagesList as HTMLElement).getByText("nmap"),
    ).toBeInTheDocument();
    expect(
      within(messagesList as HTMLElement).getByText("httpx"),
    ).toBeInTheDocument();
    expect(
      within(messagesList as HTMLElement).getByText("2 observations"),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
