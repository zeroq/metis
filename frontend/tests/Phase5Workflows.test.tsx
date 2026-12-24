import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
} from "./testUtils";

const report = {
  id: "99999999-9999-9999-9999-999999999999",
  title: "Acme Technical Report",
  template: "TECHNICAL",
  template_name: "Technical",
  status: "RELEASED",
  status_name: "Released",
  generated_by: "lead",
  template_version: "1.0.0",
  template_commit_hash: "f".repeat(40),
  template_path: "report-templates/technical.yaml",
  template_sha256: "1".repeat(64),
  reviewed_by: "reviewer",
  reviewed_at: "2026-12-19T10:05:00Z",
  review_rationale: "Verified.",
  released_by: "lead",
  released_at: "2026-12-19T10:10:00Z",
  release_rationale: "Approved.",
  regenerated_from: null,
  html_path: "engagements/acme-web/reports/report.html",
  html_sha256: "2".repeat(64),
  pdf_path: "engagements/acme-web/reports/report.pdf",
  pdf_sha256: "3".repeat(64),
  finding_count: 2,
  evidence_count: 3,
  source_hash: "a".repeat(64),
  sha256: "b".repeat(64),
  manifest_sha256: "c".repeat(64),
  git_commit_hash: "d".repeat(40),
  git_path: "engagements/acme-web/reports/report.md",
  manifest_path: "engagements/acme-web/reports/manifest.json",
  created_at: "2026-12-19T10:00:00Z",
};

const proposal = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  engagement: "11111111-1111-1111-1111-111111111111",
  entry_id: "sqli-pattern",
  version: "1.0.0",
  title: "SQL injection pattern",
  category: "vulnerability-pattern",
  category_name: "Vulnerability pattern",
  summary: "Detect error-based SQL injection.",
  content: "Details",
  tags: [],
  safety_notes: [],
  provenance: {
    source: "engagement:acme-web",
    engagement_slug: "acme-web",
    finding_ids: [],
    curated_by: "lead",
    curated_at: "2026-12-19T10:00:00Z",
  },
  status: "PENDING_REVIEW",
  status_name: "Pending review",
  submitted_by: "lead",
  submitted_at: "2026-12-19T10:00:00Z",
  reviewed_by: null,
  reviewed_at: null,
  review_rationale: "",
  git_commit_hash: "",
  git_path: "",
  published_at: null,
  metadata: {},
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:00:00Z",
};

const entry = {
  id: "sqli-pattern",
  version: "1.0.0",
  title: "SQL injection pattern",
  category: "vulnerability-pattern",
  summary: "Detect error-based SQL injection.",
  tags: [],
  safety_notes: [],
  provenance: {
    source: "engagement:acme-web",
    engagement_slug: "acme-web",
    finding_ids: [],
    curated_by: "lead",
    curated_at: "2026-12-19T10:00:00Z",
  },
  path: "knowledge-base/vulnerability-pattern/sqli-pattern.yaml",
  commit_hash: "e".repeat(40),
};

function setupFetch(routes: Record<string, (method: string, body: unknown) => Response>) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url === "/api/auth/session/") {
      return jsonResponse(authenticatedSession);
    }
    const handler = routes[`${method} ${url}`];
    if (!handler) {
      return jsonResponse({ detail: `Unexpected ${method} ${url}` }, 404);
    }
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    return handler(method, body);
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Phase 5 reports workflow", () => {
  it("shows an empty state when there are no reports", async () => {
    setupFetch({
      "GET /api/engagements/acme-web/reports/": () => jsonResponse([]),
    });
    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web/reports" });
    expect(await screen.findByText("No reports")).toBeTruthy();
  });

  it("generates and exports a report", async () => {
    const posted: unknown[] = [];
    const exported: string[] = [];
    setupFetch({
      "GET /api/engagements/acme-web/reports/": () => jsonResponse([report]),
      "POST /api/engagements/acme-web/reports/": (_method, body) => {
        posted.push(body);
        return jsonResponse(report, 201);
      },
      [`GET /api/engagements/acme-web/reports/${report.id}/export/?format=markdown`]: () => {
        exported.push("markdown");
        return new Response("# Report", {
          status: 200,
          headers: { "Content-Type": "text/markdown" },
        });
      },
    });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:report");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web/reports" });
    expect(await screen.findByText("Acme Technical Report")).toBeTruthy();
    expect(screen.getByText(/Confirmed findings: 2/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "New report" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Generate Report" }));
    await waitFor(() =>
      expect(posted).toEqual([{ title: "New report", template: "TECHNICAL" }]),
    );

    fireEvent.click(
      screen.getAllByRole("button", { name: "Export Markdown" })[0],
    );
    await waitFor(() => expect(exported).toEqual(["markdown"]));
  });

  it("shows report diff and exports released HTML/PDF artifacts", async () => {
    const exported: string[] = [];
    setupFetch({
      "GET /api/engagements/acme-web/reports/": () => jsonResponse([report]),
      [`GET /api/engagements/acme-web/reports/${report.id}/diff/`]: () =>
        jsonResponse({
          report_id: report.id,
          report_source_hash: report.source_hash,
          current_source_hash: "f".repeat(64),
          has_changes: true,
          findings: {
            added: [{ id: "new-finding", title: "New SSRF" }],
            removed: [],
            changed: [],
          },
          evidence: { added: [], removed: [], changed: [] },
          counts: {
            findings_added: 1,
            findings_removed: 0,
            findings_changed: 0,
            evidence_added: 0,
            evidence_removed: 0,
            evidence_changed: 0,
          },
        }),
      [`GET /api/engagements/acme-web/reports/${report.id}/export/?format=html`]: () => {
        exported.push("html");
        return new Response("<html></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      },
      [`GET /api/engagements/acme-web/reports/${report.id}/export/?format=pdf`]: () => {
        exported.push("pdf");
        return new Response("%PDF-1.4", {
          status: 200,
          headers: { "Content-Type": "application/pdf" },
        });
      },
    });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:report");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web/reports" });
    expect(await screen.findByText("Acme Technical Report")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Check for Newer Findings" }));
    expect(await screen.findByText(/Newer confirmed findings/)).toBeTruthy();
    expect(screen.getByText(/Added finding: New SSRF/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Export HTML" }));
    await waitFor(() => expect(exported).toContain("html"));
    fireEvent.click(screen.getByRole("button", { name: "Export PDF" }));
    await waitFor(() => expect(exported).toContain("pdf"));
  });

  it("shows an error state with retry when reports fail to load", async () => {
    setupFetch({
      "GET /api/engagements/acme-web/reports/": () =>
        jsonResponse({ detail: "You do not have access." }, 403),
    });
    renderWithProviders(<AppRoutes />, { route: "/engagements/acme-web/reports" });
    expect(await screen.findByText("Could not load reports")).toBeTruthy();
    expect(await screen.findByText(/You do not have access/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
  });
});

describe("Phase 5 knowledge workflow", () => {
  it("creates a proposal, reviews it, and shows catalog entries", async () => {
    const reviewPosts: unknown[] = [];
    setupFetch({
      "GET /api/engagements/acme-web/knowledge/": () => jsonResponse([proposal]),
      "GET /api/knowledge/catalog/": () => jsonResponse([entry]),
      "POST /api/engagements/acme-web/knowledge/": () => jsonResponse(proposal, 201),
      [`POST /api/engagements/acme-web/knowledge/${proposal.id}/review/`]: (
        _method,
        body,
      ) => {
        reviewPosts.push(body);
        return jsonResponse({ ...proposal, status: "PUBLISHED" });
      },
    });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/knowledge",
    });

    expect((await screen.findAllByText("SQL injection pattern")).length).toBeGreaterThan(0);
    expect(
      screen.getByText(/knowledge-base\/vulnerability-pattern\/sqli-pattern.yaml/),
    ).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Entry ID"), {
      target: { value: "new-pattern" },
    });
    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "New pattern" },
    });
    fireEvent.change(screen.getByLabelText("Summary"), {
      target: { value: "A summary" },
    });
    fireEvent.change(screen.getByLabelText("Content"), {
      target: { value: "Details" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Proposal" }));
    await waitFor(() =>
      expect(
        screen.getAllByText("SQL injection pattern").length,
      ).toBeGreaterThan(0),
    );

    fireEvent.change(screen.getByLabelText("Decision"), {
      target: { value: "APPROVE" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Submit Review" }));
    await waitFor(() =>
      expect(reviewPosts).toEqual([{ decision: "APPROVE", rationale: "" }]),
    );
  });

  it("shows empty proposal and catalog states", async () => {
    setupFetch({
      "GET /api/engagements/acme-web/knowledge/": () => jsonResponse([]),
      "GET /api/knowledge/catalog/": () => jsonResponse([]),
    });
    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/knowledge",
    });
    expect(
      await screen.findByText(/No proposals yet/),
    ).toBeTruthy();
    expect(screen.getByText("No published entries")).toBeTruthy();
  });

  it("supports review diffs, assignment, lifecycle actions, and catalog filters", async () => {
    const publishedProposal = {
      ...proposal,
      id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      entry_id: "retire-me",
      title: "Retire me",
      status: "PUBLISHED",
      status_name: "Published",
    };
    const assigned: unknown[] = [];
    const retired: unknown[] = [];
    const catalogRequests: string[] = [];
    setupFetch({
      "GET /api/engagements/acme-web/knowledge/": () =>
        jsonResponse([proposal, publishedProposal]),
      "GET /api/knowledge/catalog/": () => {
        catalogRequests.push("default");
        return jsonResponse([entry]);
      },
      "GET /api/knowledge/catalog/?q=sql&lifecycle=retired": () => {
        catalogRequests.push("filtered");
        return jsonResponse([]);
      },
      "GET /api/engagements/acme-web/knowledge/reviewers/": () =>
        jsonResponse([{ username: "reviewer", role: "REVIEWER" }]),
      [`GET /api/engagements/acme-web/knowledge/${proposal.id}/diff/`]: () =>
        jsonResponse({
          proposal_id: proposal.id,
          entry_id: proposal.entry_id,
          proposed_version: "2.0.0",
          published_version: "1.0.0",
          is_new: false,
          has_changes: true,
          changes: {
            title: {
              before: "SQL injection pattern",
              after: "SQL injection pattern v2",
              changed: true,
            },
          },
          content_diff: ["-Old line", "+New line"],
          published: null,
          proposed: {},
          prior_versions: [
            {
              id: proposal.id,
              entry_id: proposal.entry_id,
              version: "1.0.0",
              title: "SQL injection pattern",
              category: "vulnerability-pattern",
              summary: "Old summary",
              content: "Old line",
              tags: [],
              safety_notes: [],
              provenance: {},
              status: "SUPERSEDED",
              git_commit_hash: "e".repeat(40),
              published_at: "2026-12-19T10:00:00Z",
            },
          ],
        }),
      [`POST /api/engagements/acme-web/knowledge/${proposal.id}/assign/`]: (
        _method,
        body,
      ) => {
        assigned.push(body);
        return jsonResponse({
          ...proposal,
          assigned_reviewer: "reviewer",
          owner: "operator",
          assigned_by: "reviewer",
        });
      },
      [`POST /api/engagements/acme-web/knowledge/${publishedProposal.id}/retire/`]: (
        _method,
        body,
      ) => {
        retired.push(body);
        return jsonResponse({
          ...publishedProposal,
          status: "RETIRED",
          retired_by: "reviewer",
        });
      },
    });

    renderWithProviders(<AppRoutes />, {
      route: "/engagements/acme-web/knowledge",
    });

    expect(await screen.findByText("Retire me")).toBeTruthy();
    expect(catalogRequests).toContain("default");

    fireEvent.click(screen.getAllByRole("button", { name: "View Diff" })[0]);
    expect(
      await screen.findByText(/Changes against published v1\.0\.0/),
    ).toBeTruthy();
    expect(screen.getByText(/Old line/)).toBeTruthy();
    expect(screen.getByText(/Prior published versions/)).toBeTruthy();
    expect(screen.getByText(/SUPERSEDED/)).toBeTruthy();

    fireEvent.change(screen.getAllByLabelText("Assigned Reviewer")[0], {
      target: { value: "reviewer" },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Assign" })[0]);
    await waitFor(() => {
      expect(assigned[0]).toMatchObject({
        assigned_reviewer: "reviewer",
        owner: "lead",
      });
    });

    expect(await screen.findByText("Retire me")).toBeTruthy();
    fireEvent.change(screen.getAllByLabelText("Retirement rationale")[0], {
      target: { value: "No longer accurate." },
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Retire" })[0]);
    await waitFor(() => {
      expect(retired[0]).toEqual({ rationale: "No longer accurate." });
    });

    fireEvent.change(screen.getByLabelText("Search catalog"), {
      target: { value: "sql" },
    });
    fireEvent.change(screen.getByLabelText("Lifecycle"), {
      target: { value: "retired" },
    });
    await waitFor(() => expect(catalogRequests).toContain("filtered"));
    expect(await screen.findByText("No published entries")).toBeTruthy();
  });
});
