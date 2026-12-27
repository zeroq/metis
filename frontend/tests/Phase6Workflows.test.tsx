import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
  sessionUser,
} from "./testUtils";

function page<T>(results: T[]) {
  return { count: results.length, next: null, previous: null, results };
}

const messageId = "33333333-3333-3333-3333-333333333331";
const taskId = "44444444-4444-4444-4444-444444444441";
const findingId = "55555555-5555-5555-5555-555555555551";
const credentialId = "66666666-6666-6666-6666-666666666661";

const baseMessage = {
  id: messageId,
  engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  task_id: taskId,
  finding_id: findingId,
  agent_run_id: null,
  sender_type: "AGENT",
  sender_actor: null,
  sender: "web-testing-agent",
  recipient_type: "HUMAN",
  recipient: "lead",
  recipient_role: "",
  thread_id: messageId,
  mentions: [],
  parent_message_id: null,
  message_type: "QUESTION",
  schema_version: 1,
  payload: {
    question: "Should we test the admin export endpoint?",
    rationale: "Found an authenticated export route.",
  },
  routes: [],
  is_read: false,
  read_at: null as string | null,
  task: { id: taskId, title: "Probe admin routes", status: "WAITING_FOR_INPUT" },
  finding: {
    id: findingId,
    title: "Export authorization gap",
    status: "NEEDS_HUMAN_REVIEW",
    severity: "HIGH",
  },
  reply_count: 0,
  can_reply: true,
  correlation_id: null,
  created_at: "2026-12-24T09:00:00Z",
};

const replyMessage = {
  ...baseMessage,
  id: "33333333-3333-3333-3333-333333333339",
  sender_type: "HUMAN",
  sender_actor: "lead",
  sender: "lead",
  message_type: "DECISION",
  payload: {
    decision: "proceed",
    rationale: "Within approved scope.",
  },
  parent_message_id: messageId,
  is_read: true,
  reply_count: 0,
  can_reply: false,
};

describe("Human inbox UI (#27)", () => {
  it("lists actionable messages with links, marks read, and sends structured replies", async () => {
    let message = { ...baseMessage };
    let replyBody: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (
          (url === "/api/engagements/acme/messages/inbox/" ||
            url.startsWith("/api/engagements/acme/messages/inbox/?")) &&
          method === "GET"
        ) {
          return jsonResponse({
            ...page([message]),
            unread_count: message.is_read ? 0 : 1,
          });
        }
        if (
          url === `/api/engagements/acme/messages/${messageId}/read/` &&
          method === "POST"
        ) {
          message = { ...message, is_read: true, read_at: "2026-12-24T09:05:00Z" };
          return jsonResponse({
            message_id: messageId,
            is_read: true,
            read_at: message.read_at,
          });
        }
        if (
          url === `/api/engagements/acme/messages/${messageId}/unread/` &&
          method === "POST"
        ) {
          message = { ...message, is_read: false, read_at: null };
          return jsonResponse({
            message_id: messageId,
            is_read: false,
            read_at: null,
          });
        }
        if (
          url === `/api/engagements/acme/messages/${messageId}/reply/` &&
          method === "POST"
        ) {
          replyBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          message = { ...message, is_read: true, reply_count: 1 };
          return jsonResponse(replyMessage, 201);
        }
        if (
          url === `/api/engagements/acme/messages/${messageId}/thread/` &&
          method === "GET"
        ) {
          return jsonResponse({
            root_message_id: messageId,
            thread_id: messageId,
            messages: [message, replyMessage],
          });
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/inbox",
    });

    expect(
      await screen.findByRole("heading", { name: "Human inbox" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("Should we test the admin export endpoint?"),
    ).toBeInTheDocument();
    expect(screen.getByText("Unread:")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Task: Probe admin routes/ }),
    ).toHaveAttribute("href", `/engagements/acme/tasks/${taskId}`);
    expect(
      screen.getByRole("link", { name: /Finding: Export authorization gap/ }),
    ).toHaveAttribute("href", "/engagements/acme/findings");

    fireEvent.click(screen.getByRole("button", { name: "Mark read" }));
    expect(
      await screen.findByRole("button", { name: "Mark unread" }),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Decision"), {
      target: { value: "proceed" },
    });
    fireEvent.change(screen.getByLabelText("Rationale"), {
      target: { value: "Within approved scope." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));

    await waitFor(() => {
      expect(replyBody).toMatchObject({
        payload: { decision: "proceed", rationale: "Within approved scope." },
        rationale: "Within approved scope.",
        idempotency_key: `inbox-reply-${messageId}`,
      });
    });

    fireEvent.click(
      await screen.findByRole("button", { name: "Show thread (1)" }),
    );
    expect(
      await screen.findByText(/Within approved scope\./, { selector: "pre" }),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});

describe("Provider routing and secret management UI (#28/#31)", () => {
  it("saves model policy, adds provider routes, and manages credential references", async () => {
    let putPolicyBody: Record<string, unknown> | null = null;
    let routeBody: Record<string, unknown> | null = null;
    let credentialBody: Record<string, unknown> | null = null;
    let rotateBody: Record<string, unknown> | null = null;
    let validateCalls = 0;
    const staffUser = { ...sessionUser, is_staff: true };
    const credential = {
      id: credentialId,
      engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      provider: "openrouter",
      name: "primary",
      backend: "ENV",
      secret_ref: "OPENROUTER_API_KEY",
      options: {},
      status: "ACTIVE",
      version: 1,
      last_validated_at: null,
      last_rotated_at: null,
      next_rotation_at: null,
      rotation_interval_seconds: 0,
      last_error: "",
      created_by: "lead",
      created_at: "2026-12-24T09:00:00Z",
      updated_at: "2026-12-24T09:00:00Z",
    };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse({
            authenticated: true,
            user: staffUser,
          });
        }
        if (url === "/api/engagements/acme/model-policy/" && method === "GET") {
          return jsonResponse({
            engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            model_policy: {
              default_provider: "openrouter",
              default_model: "openrouter/auto",
            },
          });
        }
        if (url === "/api/engagements/acme/model-policy/" && method === "PUT") {
          putPolicyBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          return jsonResponse({
            engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            model_policy: putPolicyBody.model_policy,
          });
        }
        if (
          (url === "/api/provider-defaults/" ||
            url.startsWith("/api/provider-defaults/?")) &&
          method === "GET"
        ) {
          return jsonResponse({
            configured: {
              default_provider: "",
              default_model: "",
              configured: false,
              valid: true,
              validation_error: "",
              updated_by: null,
              updated_at: null,
            },
            environment: {
              default_provider: "openai_compatible",
              default_model: "gpt-4o-mini",
            },
            effective: {
              default_provider: "openrouter",
              default_model: "openrouter/auto",
              source: "engagement.default",
              source_label: "Engagement policy",
            },
            credentials: [
              {
                provider: "openrouter",
                key_name: "OPENROUTER_API_KEY",
                configured: true,
                status: "CONFIGURED",
              },
            ],
            recent_changes: [],
            precedence: [],
            can_manage: false,
            resolution: {
              provider: "openrouter",
              model: "openrouter/auto",
              source: "engagement.default",
              source_label: "Engagement policy",
              rule_name: "engagement.default",
              excluded_count: 0,
            },
          });
        }
        if (url === "/api/provider-routes/" && method === "GET") {
          return jsonResponse(page([]));
        }
        if (url === "/api/provider-routes/" && method === "POST") {
          routeBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse(
            {
              id: "77777777-7777-7777-7777-777777777771",
              name: routeBody.name,
              agent_role: routeBody.agent_role,
              capability_tier: routeBody.capability_tier,
              provider: routeBody.provider,
              model: routeBody.model,
              priority: routeBody.priority,
              enabled: true,
              required_capabilities: routeBody.required_capabilities,
              metadata: {},
              created_at: "2026-12-24T09:00:00Z",
              updated_at: "2026-12-24T09:00:00Z",
            },
            201,
          );
        }
        if (url === "/api/provider-health/" && method === "GET") {
          return jsonResponse(
            page([
              {
                id: "88888888-8888-8888-8888-888888888881",
                provider: "openrouter",
                model: "openrouter/auto",
                status: "DEGRADED",
                consecutive_failures: 1,
                failure_count: 1,
                success_count: 4,
                last_error_code: "ProviderRateLimitError",
                last_error_summary: "429 rate limited",
                last_success_at: "2026-12-24T08:00:00Z",
                last_failure_at: "2026-12-24T09:00:00Z",
                last_checked_at: "2026-12-24T09:00:00Z",
                cooldown_until: null,
                metadata: {},
                updated_at: "2026-12-24T09:00:00Z",
              },
            ]),
          );
        }
        if (
          url === "/api/engagements/acme/secret-credentials/" &&
          method === "GET"
        ) {
          return jsonResponse(page([credential]));
        }
        if (
          url === "/api/engagements/acme/secret-credentials/" &&
          method === "POST"
        ) {
          credentialBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          return jsonResponse(
            {
              ...credential,
              id: "99999999-9999-9999-9999-999999999991",
              name: credentialBody.name,
              backend: credentialBody.backend,
              secret_ref: credentialBody.secret_ref,
            },
            201,
          );
        }
        if (
          url ===
            `/api/engagements/acme/secret-credentials/${credentialId}/validate/` &&
          method === "POST"
        ) {
          validateCalls += 1;
          return jsonResponse({
            ...credential,
            last_validated_at: "2026-12-24T09:10:00Z",
          });
        }
        if (
          url ===
            `/api/engagements/acme/secret-credentials/${credentialId}/rotate/` &&
          method === "POST"
        ) {
          rotateBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonResponse({ ...credential, version: 2 });
        }
        if (
          url === "/api/engagements/acme/secret-access-audits/" &&
          method === "GET"
        ) {
          return jsonResponse(
            page([
              {
                id: "aaaaaaaa-1111-1111-1111-111111111111",
                engagement_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                credential_id: credentialId,
                provider: "openrouter",
                secret_name: "primary",
                backend: "ENV",
                action: "REGISTER",
                success: true,
                error_code: "",
                detail: "Registered secret credential reference.",
                actor: "lead",
                actor_name: "lead",
                correlation_id: "",
                created_at: "2026-12-24T09:00:00Z",
              },
            ]),
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme/agent-config",
    });

    expect(
      await screen.findByRole("heading", {
        name: "Provider routing & credentials",
      }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/429 rate limited/)).toBeInTheDocument();
    expect(await screen.findByText(/Registered secret credential/)).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", {
        name: "Effective routing for this engagement",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText("Engagement policy").length,
    ).toBeGreaterThan(0);

    fireEvent.change(screen.getByLabelText("Model policy JSON"), {
      target: {
        value: JSON.stringify({
          default_provider: "openrouter",
          default_model: "openrouter/auto",
          fallback_routes: [
            { provider: "openai_compatible", model: "gpt-4o-mini" },
          ],
        }),
      },
    });
    fireEvent.change(screen.getByLabelText("Policy rationale"), {
      target: { value: "Prefer OpenRouter with compatible fallback." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save model policy" }));
    await waitFor(() => {
      expect(putPolicyBody).toMatchObject({
        rationale: "Prefer OpenRouter with compatible fallback.",
        model_policy: {
          default_provider: "openrouter",
          fallback_routes: [
            { provider: "openai_compatible", model: "gpt-4o-mini" },
          ],
        },
      });
    });
    expect(await screen.findByText("Model policy saved.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Route name"), {
      target: { value: "recon-route" },
    });
    fireEvent.change(screen.getByLabelText("Agent role"), {
      target: { value: "recon" },
    });
    fireEvent.change(screen.getByLabelText("Model"), {
      target: { value: "anthropic/claude-sonnet-4" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add provider route" }));
    await waitFor(() => {
      expect(routeBody).toMatchObject({
        name: "recon-route",
        agent_role: "recon",
        provider: "openrouter",
        model: "anthropic/claude-sonnet-4",
        required_capabilities: ["tool_calling"],
      });
    });

    fireEvent.change(screen.getByLabelText("Credential name"), {
      target: { value: "vault-primary" },
    });
    fireEvent.change(screen.getByLabelText("Secret backend"), {
      target: { value: "VAULT" },
    });
    fireEvent.change(screen.getByLabelText("Non-secret reference"), {
      target: { value: "metis/openrouter" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Register credential reference" }),
    );
    await waitFor(() => {
      expect(credentialBody).toMatchObject({
        provider: "openrouter",
        name: "vault-primary",
        backend: "VAULT",
        secret_ref: "metis/openrouter",
      });
    });

    fireEvent.click(screen.getByRole("button", { name: "Validate credential" }));
    await waitFor(() => expect(validateCalls).toBe(1));

    fireEvent.click(screen.getByRole("button", { name: "Rotate reference" }));
    fireEvent.change(screen.getByLabelText("New non-secret reference"), {
      target: { value: "metis/openrouter-v2" },
    });
    fireEvent.change(screen.getByLabelText("Rotation rationale"), {
      target: { value: "Scheduled rotation" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Rotate credential" }));
    await waitFor(() => {
      expect(rotateBody).toMatchObject({
        new_secret_ref: "metis/openrouter-v2",
        rationale: "Scheduled rotation",
      });
    });
    fetchMock.mockRestore();
  });
});
