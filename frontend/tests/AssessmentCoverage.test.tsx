import { screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AssessmentCoveragePanel } from "../src/components/AssessmentCoveragePanel";
import { jsonResponse, renderWithProviders } from "./testUtils";

function coverageSummary(overrides: Record<string, unknown> = {}) {
  return {
    schema_version: 1,
    engagement: "acme-web",
    evaluated_at: "2026-12-30T10:00:00Z",
    completion_policy: {
      required_categories: ["recon", "web", "api", "validation", "poc"],
      require_all_scope_units: true,
      require_all_targets_processed: true,
      require_endpoint_tests: true,
      require_candidate_findings_resolved: true,
      require_pocs_settled: true,
      require_no_blocking_attention: true,
      auto_complete: true,
    },
    scope: {
      approved_units: 1,
      status: "COVERED",
      units: [],
    },
    targets: { total: 1, processed: 1, items: [] },
    endpoints: {
      total: 1,
      covered: 0,
      skipped: 0,
      unresolved: [
        {
          id: "ep-1",
          target_id: "t-1",
          method: "GET",
          url: "http://192.0.2.10:3000/",
          endpoint_class: "web",
          auth_context: "anonymous",
          status: "IN_PROGRESS",
          task_ids: ["task-1"],
          reasons: ["Endpoint test work is queued or running."],
        },
      ],
      items: [],
    },
    endpoint_classes: {},
    auth_contexts: {},
    categories: {
      recon: {
        applicable: true,
        status: "COMPLETED",
        complete: true,
        required: true,
        reasons: [],
        counts: {},
      },
      web: {
        applicable: true,
        status: "IN_PROGRESS",
        complete: false,
        required: true,
        reasons: ["Endpoint test work is queued or running."],
        counts: {},
      },
      api: {
        applicable: false,
        status: "NOT_APPLICABLE",
        complete: true,
        required: true,
        reasons: [],
        counts: {},
      },
      validation: {
        applicable: true,
        status: "BLOCKED",
        complete: false,
        required: true,
        reasons: ["Finding 'SQL injection' is unresolved (NEW)."],
        counts: {},
      },
      poc: {
        applicable: false,
        status: "NOT_APPLICABLE",
        complete: true,
        required: true,
        reasons: [],
        counts: {},
      },
    },
    findings: {
      total: 1,
      confirmed: [],
      unresolved: ["finding-1"],
      by_status: { NEW: 1 },
      open_challenges: [],
    },
    pocs: { settled: 0, items: [] },
    unresolved_evidence_questions: [
      {
        kind: "OPEN_EVIDENCE_REQUEST",
        id: "challenge-1",
        summary: "Provide reproduction evidence.",
      },
    ],
    pending_attention: {
      human_attention: [],
      gates: [
        {
          id: "approval-1",
          action_type: "HUMAN_ATTENTION",
          status: "PENDING",
          rationale: "Confirm whether to continue testing.",
          task_id: "task-1",
        },
      ],
    },
    completion: {
      is_complete: false,
      can_complete: false,
      eligible: false,
      auto_complete: true,
      blocking_reasons: [
        "Endpoint GET http://192.0.2.10:3000/ is IN_PROGRESS.",
        "Required category 'validation' is BLOCKED: Finding 'SQL injection' is unresolved (NEW).",
        "Pending HUMAN_ATTENTION gate approval-1 requires a human decision.",
      ],
      blocking_items: [],
      criteria: {},
    },
    stats: {},
    ...overrides,
  };
}

describe("assessment coverage panel", () => {
  it("explains remaining coverage, categories, evidence questions, and pending gates", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/engagements/acme-web/assessment/coverage/") {
        return jsonResponse(coverageSummary());
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    renderWithProviders(<AssessmentCoveragePanel slug="acme-web" />);

    expect(await screen.findByText("Assessment coverage & completion")).toBeInTheDocument();
    expect(await screen.findAllByText("INCOMPLETE")).not.toHaveLength(0);
    expect(screen.getByText("Remaining before completion")).toBeInTheDocument();
    expect(
      screen.getByText(/Endpoint GET http:\/\/192\.0\.2\.10:3000\/ is IN_PROGRESS/),
    ).toBeInTheDocument();
    expect(screen.getByText("Web testing")).toBeInTheDocument();
    expect(screen.getByText("Validation")).toBeInTheDocument();
    expect(screen.getByText("Provide reproduction evidence.")).toBeInTheDocument();
    expect(screen.getByText("Confirm whether to continue testing.")).toBeInTheDocument();
    expect(screen.getByText("Review gate")).toBeInTheDocument();
    expect(
      screen.getAllByText(/GET http:\/\/192\.0\.2\.10:3000\//).length,
    ).toBeGreaterThan(0);
  });

  it("shows a completed engagement and satisfied criteria", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/engagements/acme-web/assessment/coverage/") {
        return jsonResponse(
          coverageSummary({
            endpoints: {
              total: 1,
              covered: 1,
              skipped: 0,
              unresolved: [],
              items: [],
            },
            unresolved_evidence_questions: [],
            pending_attention: { human_attention: [], gates: [] },
            categories: {
              recon: {
                applicable: true,
                status: "COMPLETED",
                complete: true,
                required: true,
                reasons: [],
                counts: {},
              },
            },
            completion: {
              is_complete: true,
              can_complete: true,
              eligible: true,
              auto_complete: true,
              blocking_reasons: [],
              blocking_items: [],
              criteria: {},
            },
          }),
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    renderWithProviders(<AssessmentCoveragePanel slug="acme-web" />);
    expect(await screen.findAllByText("COMPLETED")).not.toHaveLength(0);
    expect(
      screen.getByText(
        /All completion criteria are satisfied and the engagement is complete/,
      ),
    ).toBeInTheDocument();
  });
});
