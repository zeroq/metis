import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  jsonResponse,
  renderWithProviders,
  sessionUser,
} from "./testUtils";

const staffUser = { ...sessionUser, username: "staff", is_staff: true };

function makeSnapshot(overrides: Record<string, unknown> = {}) {
  return {
    configured: {
      default_provider: "",
      default_model: "",
      configured: false,
      valid: true,
      validation_error: "",
      updated_by: null as string | null,
      updated_at: null as string | null,
    },
    environment: {
      default_provider: "openai_compatible",
      default_model: "gpt-4o-mini",
    },
    effective: {
      default_provider: "openai_compatible",
      default_model: "gpt-4o-mini",
      source: "environment",
      source_label: "Environment fallback",
    },
    credentials: [
      {
        provider: "openai_compatible",
        key_name: "OPENAI_API_KEY",
        configured: true,
        status: "CONFIGURED",
      },
      {
        provider: "openrouter",
        key_name: "OPENROUTER_API_KEY",
        configured: false,
        status: "MISSING",
      },
    ],
    recent_changes: [] as Array<Record<string, unknown>>,
    precedence: [
      "Per-task explicit provider/model override",
      "Engagement model_policy role/capability/default routes",
      "UI-configured global defaults",
      "Environment METIS_DEFAULT_PROVIDER / METIS_DEFAULT_MODEL fallback",
    ],
    can_manage: true,
    ...overrides,
  };
}

describe("Global model defaults UI (#63)", () => {
  it("shows effective defaults, credential availability, saves updates, and clears back to environment fallback", async () => {
    let snapshot = makeSnapshot();
    const putBodies: Array<Record<string, unknown>> = [];
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse({ authenticated: true, user: staffUser });
        }
        if (url === "/api/provider-defaults/" && method === "GET") {
          return jsonResponse(snapshot);
        }
        if (url === "/api/provider-defaults/" && method === "PUT") {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          putBodies.push(body);
          const provider = String(body.default_provider ?? "");
          const model = String(body.default_model ?? "");
          const configured = Boolean(provider && model);
          snapshot = makeSnapshot({
            configured: {
              default_provider: provider,
              default_model: model,
              configured,
              valid: true,
              validation_error: "",
              updated_by: configured ? "staff" : null,
              updated_at: configured ? "2026-12-27T10:00:00Z" : null,
            },
            effective: configured
              ? {
                  default_provider: provider,
                  default_model: model,
                  source: "ui_config",
                  source_label: "UI config",
                }
              : {
                  default_provider: "openai_compatible",
                  default_model: "gpt-4o-mini",
                  source: "environment",
                  source_label: "Environment fallback",
                },
            recent_changes: [
              {
                id: "change-1",
                actor: "staff",
                actor_name: "staff",
                action: configured ? "UPDATED" : "CLEARED",
                previous_provider: configured ? "" : "openrouter",
                previous_model: configured ? "" : "openrouter/auto",
                new_provider: provider,
                new_model: model,
                rationale: body.rationale,
                created_at: "2026-12-27T10:00:00Z",
              },
              ...(snapshot.recent_changes ?? []),
            ],
            changed: true,
          });
          return jsonResponse(snapshot);
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/settings/provider-defaults",
    });

    expect(
      await screen.findByRole("heading", { name: "Global model defaults" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("No UI global default configured"),
    ).toBeInTheDocument();
    expect(screen.getByText("Environment fallback")).toBeInTheDocument();
    expect(screen.getByText("CONFIGURED")).toBeInTheDocument();
    expect(screen.getByText("MISSING")).toBeInTheDocument();
    expect(screen.getByText("OPENAI_API_KEY")).toBeInTheDocument();
    expect(screen.getByText("OPENROUTER_API_KEY")).toBeInTheDocument();
    expect(
      screen.getByText("No global default changes recorded yet"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/sk-live-secret/),
    ).not.toBeInTheDocument();

    const providerSelect = screen.getByLabelText("Default provider");
    const modelInput = screen.getByLabelText("Default model");
    const rationaleInput = screen.getByLabelText("Change rationale");
    expect(providerSelect).toHaveValue("");
    expect(modelInput).toHaveValue("");

    fireEvent.change(providerSelect, { target: { value: "openrouter" } });
    fireEvent.change(modelInput, {
      target: { value: "openrouter/auto" },
    });
    fireEvent.change(rationaleInput, {
      target: { value: "Use OpenRouter for platform runs." },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Save global defaults" }),
    );

    await waitFor(() => {
      expect(putBodies[0]).toEqual({
        default_provider: "openrouter",
        default_model: "openrouter/auto",
        rationale: "Use OpenRouter for platform runs.",
      });
    });
    expect(
      await screen.findByText("Global defaults saved."),
    ).toBeInTheDocument();
    expect(screen.getAllByText("UI config").length).toBeGreaterThan(0);
    expect(screen.getByText(/Use OpenRouter for platform runs\./)).toBeInTheDocument();
    expect(screen.getByText("UPDATED")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Change rationale"), {
      target: { value: "Rollback to environment fallback." },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Clear to environment fallback" }),
    );
    await waitFor(() => {
      expect(putBodies[1]).toEqual({
        default_provider: "",
        default_model: "",
        rationale: "Rollback to environment fallback.",
      });
    });
    expect(
      await screen.findByText(
        "Global default override cleared. Environment fallback is now effective.",
      ),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("No UI global default configured"),
    ).toBeInTheDocument();
    expect(screen.getByText("CLEARED")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Clear to environment fallback" }),
    ).toBeDisabled();
    fetchMock.mockRestore();
  });

  it("shows loading, retryable failure, read-only access state, and empty credential/changes states", async () => {
    let attempts = 0;
    const regularUser = { ...sessionUser, username: "operator" };
    const readOnlySnapshot = makeSnapshot({
      can_manage: false,
      configured: {
        default_provider: "openrouter",
        default_model: "openrouter/auto",
        configured: true,
        valid: true,
        validation_error: "",
        updated_by: "staff",
        updated_at: "2026-12-27T09:00:00Z",
      },
      effective: {
        default_provider: "openrouter",
        default_model: "openrouter/auto",
        source: "ui_config",
        source_label: "UI config",
      },
      credentials: [],
      recent_changes: [],
    });
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = String(input);
        if (url === "/api/auth/session/") {
          return jsonResponse({ authenticated: true, user: regularUser });
        }
        if (url === "/api/provider-defaults/") {
          attempts += 1;
          if (attempts === 1) {
            return jsonResponse({ detail: "Defaults database unavailable." }, 500);
          }
          return jsonResponse(readOnlySnapshot);
        }
        throw new Error(`Unexpected fetch: ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/settings/provider-defaults",
    });

    expect(
      await screen.findByText("Defaults database unavailable."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Could not load global model defaults"),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));

    expect(
      await screen.findByText(/Read-only view\. Only authorized staff\/operators/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Configured override:/)).toBeInTheDocument();
    expect(
      screen.queryByLabelText("Default provider"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Save global defaults" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText("No provider credential status available"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No global default changes recorded yet"),
    ).toBeInTheDocument();
    expect(attempts).toBe(2);
    fetchMock.mockRestore();
  });

  it("surfaces backend validation errors without claiming success", async () => {
    const snapshot = makeSnapshot();
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse({ authenticated: true, user: staffUser });
        }
        if (url === "/api/provider-defaults/" && method === "GET") {
          return jsonResponse(snapshot);
        }
        if (url === "/api/provider-defaults/" && method === "PUT") {
          return jsonResponse(
            {
              default_provider: ["Unsupported provider 'anthropic'. Choose one of ['openai_compatible', 'openrouter']."],
            },
            400,
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/settings/provider-defaults",
    });

    fireEvent.change(await screen.findByLabelText("Default provider"), {
      target: { value: "openrouter" },
    });
    fireEvent.change(screen.getByLabelText("Default model"), {
      target: { value: "openrouter/auto" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Save global defaults" }),
    );

    expect(
      await screen.findByText(/Unsupported provider 'anthropic'/),
    ).toBeInTheDocument();
    expect(screen.queryByText("Global defaults saved.")).not.toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
