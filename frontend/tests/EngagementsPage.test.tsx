import { fireEvent, screen } from "@testing-library/react";
import { Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { EngagementsPage } from "../src/pages/EngagementsPage";
import { jsonResponse, renderWithProviders } from "./testUtils";

const engagement = {
  id: "11111111-1111-1111-1111-111111111111",
  slug: "acme-web",
  name: "Acme Web",
  description: "Authorized web assessment.",
  status: "ACTIVE",
  allowed_tools: ["httpx"],
  execution_policy: { require_isolation: true },
  git_commit_hash: "a".repeat(40),
  created_by: "lead",
  created_at: "2026-12-19T10:00:00Z",
  updated_at: "2026-12-19T10:30:00Z",
};

describe("EngagementsPage", () => {
  it("shows loading then renders engagement records", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({
          count: 1,
          next: null,
          previous: null,
          results: [engagement],
        }),
      );

    renderWithProviders(
      <Routes>
        <Route path="/engagements" element={<EngagementsPage />} />
      </Routes>,
      { route: "/engagements" },
    );

    expect(screen.getByRole("status")).toHaveTextContent(
      "Loading engagements",
    );
    const link = await screen.findByRole("link", { name: "Acme Web" });
    expect(link).toHaveAttribute("href", "/engagements/acme-web");
    expect(screen.getByText("ACTIVE")).toBeInTheDocument();
    expect(screen.getByText("httpx")).toBeInTheDocument();
    expect(screen.getByText("Yes")).toBeInTheDocument();
    fetchMock.mockRestore();
  });

  it("renders an empty state when there are no engagements", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse({ count: 0, next: null, previous: null, results: [] }),
      );

    renderWithProviders(<EngagementsPage />, { route: "/engagements" });

    expect(await screen.findByText("No engagements yet")).toBeInTheDocument();
    fetchMock.mockRestore();
  });

  it("renders an accessible error state and retries", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse(
          { detail: "Authentication credentials were not provided." },
          403,
        ),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          count: 1,
          next: null,
          previous: null,
          results: [engagement],
        }),
      );

    renderWithProviders(<EngagementsPage />, { route: "/engagements" });

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not load engagements");
    expect(alert).toHaveTextContent(
      "Authentication credentials were not provided.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByRole("link", { name: "Acme Web" }),
    ).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
