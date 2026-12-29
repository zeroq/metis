import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { EngagementForm } from "../src/components/EngagementForm";
import { ExecutionControlPanel } from "../src/components/ExecutionControlPanel";
import { jsonResponse, renderWithProviders } from "./testUtils";

function executionStatus(overrides: Record<string, unknown> = {}) {
  return {
    engagement_id: "11111111-1111-1111-1111-111111111111",
    slug: "acme-web",
    status: "ACTIVE",
    stopped: false,
    stopped_at: null,
    stopped_by: null,
    stop_reason: "",
    limits: {
      allowed_kinds: ["cli", "mcp_stdio", "mcp_http"],
      max_timeout_seconds: 30,
      max_output_bytes: 2048,
      max_arguments: 7,
      max_targets: 50,
      max_memory_mb: 512,
      max_cpus: 2,
      require_isolation: true,
      max_requests_per_second_per_target: 2,
      max_requests_per_minute_per_target: 60,
      min_target_interval_ms: 250,
      max_concurrent_tool_calls_per_target: 1,
      max_concurrent_agent_runs_per_target: 2,
      blackout_windows: [
        {
          start: "22:00",
          end: "06:00",
          timezone: "Europe/Berlin",
          days: ["MON"],
        },
      ],
    },
    throttling: {
      enabled: true,
      active: true,
      active_blackout_window: null,
      recent_blocked_count: 3,
      last_blocked_at: "2026-12-29T10:00:00Z",
      last_blocked_reason:
        "Per-target rate limit exceeded for 'app.example.local'",
    },
    active: {
      agent_runs: 1,
      paused_tasks: 0,
      running_tool_invocations: 2,
    },
    ...overrides,
  };
}

describe("execution safety controls", () => {
  it("submits per-target limits and blackout windows from the engagement form", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    renderWithProviders(
      <EngagementForm
        mode="create"
        isSubmitting={false}
        onSubmit={onSubmit}
        cancelTo="/engagements"
      />,
    );

    fireEvent.change(screen.getByLabelText("Slug"), {
      target: { value: "acme-web" },
    });
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Acme Web" },
    });
    fireEvent.change(
      screen.getByLabelText("Max requests per second per target"),
      { target: { value: "2" } },
    );
    fireEvent.change(
      screen.getByLabelText("Max requests per minute per target"),
      { target: { value: "60" } },
    );
    fireEvent.change(
      screen.getByLabelText("Minimum interval per target (ms)"),
      { target: { value: "250" } },
    );
    fireEvent.change(
      screen.getByLabelText("Max concurrent tool calls per target"),
      { target: { value: "1" } },
    );
    fireEvent.change(
      screen.getByLabelText("Max concurrent agent runs per target"),
      { target: { value: "2" } },
    );
    fireEvent.change(screen.getByLabelText("Blackout windows (JSON)"), {
      target: {
        value: JSON.stringify([
          {
            start: "22:00",
            end: "06:00",
            timezone: "Europe/Berlin",
            days: ["MON"],
          },
        ]),
      },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create engagement" }),
    );

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][0]).toMatchObject({
      slug: "acme-web",
      maxRequestsPerSecond: 2,
      maxRequestsPerMinute: 60,
      minTargetIntervalMs: 250,
      maxConcurrentToolCalls: 1,
      maxConcurrentAgentRuns: 2,
      blackoutWindows: [
        {
          start: "22:00",
          end: "06:00",
          timezone: "Europe/Berlin",
          days: ["MON"],
        },
      ],
    });
  });

  it("rejects invalid blackout window JSON before submitting", async () => {
    const onSubmit = vi.fn();
    renderWithProviders(
      <EngagementForm
        mode="create"
        isSubmitting={false}
        onSubmit={onSubmit}
        cancelTo="/engagements"
      />,
    );
    fireEvent.change(screen.getByLabelText("Slug"), {
      target: { value: "acme-web" },
    });
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Acme Web" },
    });
    fireEvent.change(screen.getByLabelText("Blackout windows (JSON)"), {
      target: { value: "{not-json" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create engagement" }),
    );
    expect(
      await screen.findByText(/Invalid blackout windows:/),
    ).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("shows limits, throttling, and stops and resumes execution", async () => {
    let stopped = false;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (
          url === "/api/engagements/acme-web/execution/" &&
          method === "GET"
        ) {
          return jsonResponse(
            executionStatus(
              stopped
                ? {
                    stopped: true,
                    stopped_at: "2026-12-29T10:05:00Z",
                    stopped_by: "lead",
                    stop_reason: "Client requested pause",
                  }
                : {},
            ),
          );
        }
        if (
          url === "/api/engagements/acme-web/execution/stop/" &&
          method === "POST"
        ) {
          stopped = true;
          const body = JSON.parse(String(init?.body)) as { reason: string };
          return jsonResponse(
            executionStatus({
              stopped: true,
              stopped_at: "2026-12-29T10:05:00Z",
              stopped_by: "lead",
              stop_reason: body.reason,
            }),
          );
        }
        if (
          url === "/api/engagements/acme-web/execution/resume/" &&
          method === "POST"
        ) {
          stopped = false;
          return jsonResponse(executionStatus());
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<ExecutionControlPanel slug="acme-web" />);
    expect(
      await screen.findByText(/2\/s · 60\/min · min interval 250ms/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/3 blocked call\(s\) in the last hour/),
    ).toBeInTheDocument();
    expect(screen.getByText(/22:00-06:00 Europe\/Berlin MON/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Stop reason"), {
      target: { value: "Client requested pause" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Emergency stop execution" }),
    );
    expect(
      await screen.findByText("Execution is stopped"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Client requested pause/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Resume rationale"), {
      target: { value: "Client confirmed resume" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Resume execution" }),
    );
    await waitFor(() =>
      expect(
        screen.queryByText("Execution is stopped"),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.getByRole("button", { name: "Emergency stop execution" }),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
