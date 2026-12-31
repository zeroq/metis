import {
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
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

const scopeRule = {
  id: "22222222-2222-2222-2222-222222222222",
  rule_type: "ALLOW",
  target_kind: "DOMAIN",
  pattern: "app.example.local",
  notes: "Primary web app",
  added_by: "lead",
  created_at: "2026-12-19T10:05:00Z",
};

const auditEvent = {
  id: "33333333-3333-3333-3333-333333333333",
  actor: "lead",
  action: "ENGAGEMENT_CREATED",
  target_type: "engagement",
  target_id: engagement.id,
  summary: "Created engagement 'acme-web' with initial scope.",
  details: {},
  rationale: "",
  correlation_id: null,
  created_at: "2026-12-19T10:00:00Z",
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

function noContent(): Response {
  return new Response(null, { status: 204 });
}

describe("engagement management workflows", () => {
  it("creates an engagement and navigates to its detail page", async () => {
    let createdBody: Record<string, unknown> | null = null;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/" && method === "POST") {
          createdBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          return jsonResponse(engagement, 201);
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
          return jsonResponse(page([auditEvent]));
        }
        if (url.startsWith("/api/engagements/acme-web/events/")) {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/engagements/new" });

    const slugInput = await screen.findByLabelText("Slug");
    fireEvent.change(slugInput, {
      target: { value: "acme-web" },
    });
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Acme Web" },
    });
    fireEvent.change(screen.getByLabelText("Description"), {
      target: { value: "Authorized web assessment." },
    });
    fireEvent.change(screen.getByLabelText("Allowed tools"), {
      target: { value: "httpx, mcp.fetch" },
    });
    fireEvent.click(
      screen.getByLabelText("Require isolated (Docker) execution"),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Create engagement" }),
    );

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    expect(createdBody).toMatchObject({
      slug: "acme-web",
      name: "Acme Web",
      description: "Authorized web assessment.",
      status: "DRAFT",
      allowed_tools: ["httpx", "mcp.fetch"],
      execution_policy: { require_isolation: true },
    });
    fetchMock.mockRestore();
  });

  it("edits engagement metadata while preserving the execution policy", async () => {
    let patchedBody: Record<string, unknown> | null = null;
    let updated = false;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/" && method === "GET") {
          return jsonResponse(
            updated
              ? { ...engagement, name: "Acme Web Retest", status: "PAUSED" }
              : engagement,
          );
        }
        if (url === "/api/engagements/acme-web/" && method === "PATCH") {
          patchedBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          updated = true;
          return jsonResponse({
            ...engagement,
            name: "Acme Web Retest",
            status: "PAUSED",
          });
        }
        if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
          return jsonResponse(page([scopeRule]));
        }
        if (url === "/api/engagements/acme-web/recon/expansion/") {
          return jsonResponse(emptyReconExpansion);
        }
        if (url === "/api/engagements/acme-web/assessment/coverage/") {
          return jsonResponse(emptyAssessmentCoverage);
        }
        if (url.startsWith("/api/engagements/acme-web/audit-events/")) {
          return jsonResponse(page([auditEvent]));
        }
        if (url.startsWith("/api/engagements/acme-web/events/")) {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/edit",
    });

    const nameInput = await screen.findByLabelText("Name");
    expect(screen.getByLabelText("Slug")).toHaveAttribute("readonly");
    fireEvent.change(nameInput, { target: { value: "Acme Web Retest" } });
    fireEvent.change(screen.getByLabelText("Status"), {
      target: { value: "PAUSED" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    expect(
      await screen.findByRole("heading", { name: "Acme Web Retest" }),
    ).toBeInTheDocument();
    expect(patchedBody).toEqual({
      name: "Acme Web Retest",
      description: "Authorized web assessment.",
      status: "PAUSED",
      allowed_tools: ["httpx"],
      execution_policy: engagement.execution_policy,
      autonomy_policy: engagement.autonomy_policy,
    });
    fetchMock.mockRestore();
  });

  it("manages scope rules and archives an engagement from the detail page", async () => {
    let rules = [scopeRule];
    let archived = false;
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        calls.push({ method, url, body });

        if (url === "/api/auth/session/") {
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/engagements/acme-web/" && method === "GET") {
          return jsonResponse(
            archived ? { ...engagement, status: "ARCHIVED" } : engagement,
          );
        }
        if (url === "/api/engagements/acme-web/" && method === "DELETE") {
          archived = true;
          return noContent();
        }
        if (url.startsWith("/api/engagements/acme-web/scope-rules/")) {
          if (method === "GET") {
            return jsonResponse(page(rules));
          }
          if (method === "POST") {
            const created = {
              ...scopeRule,
              ...(body as Record<string, unknown>),
              id: "44444444-4444-4444-4444-444444444444",
            };
            rules = [...rules, created as typeof scopeRule];
            return jsonResponse(created, 201);
          }
          if (method === "PATCH") {
            const ruleId = url.split("/").slice(-2)[0];
            const updated = rules.map((rule) =>
              rule.id === ruleId
                ? { ...rule, ...(body as Record<string, unknown>) }
                : rule,
            );
            rules = updated as typeof rules;
            return jsonResponse(
              rules.find((rule) => rule.id === ruleId),
            );
          }
        }
        if (url === "/api/engagements/acme-web/recon/expansion/") {
          return jsonResponse(emptyReconExpansion);
        }
        if (url === "/api/engagements/acme-web/assessment/coverage/") {
          return jsonResponse(emptyAssessmentCoverage);
        }
        if (
          url.endsWith("/scope-rules/22222222-2222-2222-2222-222222222222/") &&
          method === "DELETE"
        ) {
          rules = rules.filter(
            (rule) => rule.id !== "22222222-2222-2222-2222-222222222222",
          );
          return noContent();
        }
        if (url.startsWith("/api/engagements/acme-web/audit-events/")) {
          return jsonResponse(page([auditEvent]));
        }
        if (url.startsWith("/api/engagements/acme-web/events/")) {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web",
    });

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();

    // Individual scope entries live on the dedicated paginated page.
    fireEvent.click(screen.getByRole("link", { name: "Scope entries" }));
    expect(
      await screen.findByRole("heading", { name: "Scope entries" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("app.example.local")).toBeInTheDocument();

    // Add a scope rule.
    fireEvent.click(screen.getByRole("button", { name: "Add scope rule" }));
    fireEvent.change(screen.getByLabelText("Pattern"), {
      target: { value: "api.example.local" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }));
    expect(await screen.findByText("api.example.local")).toBeInTheDocument();
    expect(calls).toContainEqual(
      expect.objectContaining({
        method: "POST",
        url: "/api/engagements/acme-web/scope-rules/",
        body: expect.objectContaining({
          rule_type: "ALLOW",
          target_kind: "DOMAIN",
          pattern: "api.example.local",
        }),
      }),
    );

    // Edit an existing scope rule.
    fireEvent.click(
      screen.getByRole("button", {
        name: "Edit scope rule app.example.local",
      }),
    );
    const editPattern = screen.getByLabelText("Pattern");
    expect(editPattern).toHaveValue("app.example.local");
    fireEvent.change(editPattern, {
      target: { value: "web.example.local" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Save scope rule" }),
    );
    expect(await screen.findByText("web.example.local")).toBeInTheDocument();
    expect(calls).toContainEqual(
      expect.objectContaining({
        method: "PATCH",
        url: "/api/engagements/acme-web/scope-rules/22222222-2222-2222-2222-222222222222/",
        body: expect.objectContaining({ pattern: "web.example.local" }),
      }),
    );

    // Delete a scope rule through the confirmation dialog.
    fireEvent.click(
      screen.getByRole("button", {
        name: "Delete scope rule web.example.local",
      }),
    );
    const deleteDialog = screen.getByRole("dialog", {
      name: "Delete scope rule",
    });
    fireEvent.click(
      within(deleteDialog).getByRole("button", { name: "Delete rule" }),
    );
    await waitFor(() => {
      expect(
        screen.queryByText("web.example.local"),
      ).not.toBeInTheDocument();
    });

    // Archive the engagement through the confirmation dialog.
    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Archive" }));
    const archiveDialog = screen.getByRole("dialog", {
      name: "Archive engagement",
    });
    fireEvent.click(
      within(archiveDialog).getByRole("button", {
        name: "Archive engagement",
      }),
    );
    expect(await screen.findByText("ARCHIVED")).toBeInTheDocument();
    expect(
      calls.some(
        (call) =>
          call.method === "DELETE" && call.url === "/api/engagements/acme-web/",
      ),
    ).toBe(true);
    fetchMock.mockRestore();
  });

  it("shows a permission error when archiving fails", async () => {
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
        if (url === "/api/engagements/acme-web/" && method === "DELETE") {
          return jsonResponse(
            { detail: "Only engagement leads may modify this engagement." },
            403,
          );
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
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web",
    });

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Archive" }));
    const dialog = screen.getByRole("dialog", {
      name: "Archive engagement",
    });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Archive engagement" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Only engagement leads may modify this engagement.",
    );
    fetchMock.mockRestore();
  });

  it("permanently deletes an engagement only after typed-slug confirmation", async () => {
    let deleteBody: Record<string, unknown> | null = null;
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
        if (
          url === "/api/engagements/acme-web/permanent-delete/" &&
          method === "DELETE"
        ) {
          deleteBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          return noContent();
        }
        if (url === "/api/engagements/" && method === "GET") {
          return jsonResponse(page([]));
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
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web",
    });

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Delete permanently" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Permanently delete engagement",
    });
    const confirmButton = within(dialog).getByRole("button", {
      name: "Delete permanently",
    });
    expect(confirmButton).toBeDisabled();
    fireEvent.change(
      within(dialog).getByLabelText(/Type .*acme-web.* to confirm/),
      { target: { value: "acme-web" } },
    );
    expect(confirmButton).toBeEnabled();
    fireEvent.click(confirmButton);

    expect(
      await screen.findByRole("heading", { name: "Engagements" }),
    ).toBeInTheDocument();
    expect(deleteBody).toEqual({ confirmation_slug: "acme-web" });
    expect(deleteBody).not.toEqual(
      expect.objectContaining({ confirmation_slug: "wrong" }),
    );
    fetchMock.mockRestore();
  });

  it("shows blockers when permanent deletion is refused", async () => {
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
        if (
          url === "/api/engagements/acme-web/permanent-delete/" &&
          method === "DELETE"
        ) {
          return jsonResponse(
            {
              detail:
                "Cannot permanently delete engagement 'acme-web': 2 active task(s). Stop or cancel active work, resolve pending approvals, and release active legal holds first.",
              blocked: true,
              blocking: { active_tasks: 2 },
            },
            409,
          );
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
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web",
    });

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Delete permanently" }),
    );
    const dialog = screen.getByRole("dialog", {
      name: "Permanently delete engagement",
    });
    fireEvent.change(
      within(dialog).getByLabelText(/Type .*acme-web.* to confirm/),
      { target: { value: "acme-web" } },
    );
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete permanently" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "2 active task(s)",
    );
    expect(
      screen.getByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });

  it("shows audit events on a dedicated Audit tab", async () => {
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
          return jsonResponse(page([auditEvent]));
        }
        if (url.startsWith("/api/engagements/acme-web/events/")) {
          return jsonResponse(page([]));
        }
        if (url.startsWith("/api/engagements/acme-web/tasks/")) {
          return jsonResponse(page([]));
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web",
    });

    expect(
      await screen.findByRole("heading", { name: "Acme Web" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Audit events" }),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "Audit" }));

    expect(
      await screen.findByRole("heading", { name: "Audit events", level: 1 }),
    ).toBeInTheDocument();
    expect(await screen.findByText(auditEvent.summary)).toBeInTheDocument();
    expect(screen.getByText(/ENGAGEMENT_CREATED/)).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
