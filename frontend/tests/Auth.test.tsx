import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../src/app/AppRoutes";
import {
  anonymousSession,
  authenticatedSession,
  jsonResponse,
  renderWithProviders,
} from "./testUtils";

function noContent(): Response {
  return new Response(null, { status: 204 });
}

describe("authentication flows", () => {
  it("redirects unauthenticated users to the login page", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(anonymousSession);
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/engagements" });

    expect(
      await screen.findByRole("heading", { name: "Sign in" }),
    ).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([url]) =>
        String(url).startsWith("/api/engagements"),
      ),
    ).toBe(false);
    fetchMock.mockRestore();
  });

  it("signs in, displays the session user, and sends the CSRF header", async () => {
    document.cookie = "csrftoken=csrf-test-token; path=/";
    let authenticated = false;
    let loginBody: Record<string, unknown> | null = null;
    let loginCsrfToken = "";

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(
            authenticated ? authenticatedSession : anonymousSession,
          );
        }
        if (url === "/api/auth/login/" && method === "POST") {
          loginBody = JSON.parse(String(init?.body)) as Record<
            string,
            unknown
          >;
          loginCsrfToken =
            new Headers(init?.headers).get("X-CSRFToken") ?? "";
          authenticated = true;
          return jsonResponse(authenticatedSession);
        }
        if (url === "/api/health/") {
          return jsonResponse({ status: "ok", service: "metis-web" });
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/" });

    expect(
      await screen.findByRole("heading", { name: "Sign in" }),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "lead" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct-horse-battery" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(
      await screen.findByRole("heading", { name: "Dashboard" }),
    ).toBeInTheDocument();
    expect(screen.getByText("lead")).toBeInTheDocument();
    expect(loginBody).toEqual({
      username: "lead",
      password: "correct-horse-battery",
    });
    expect(loginCsrfToken).toBe("csrf-test-token");
    fetchMock.mockRestore();
  });

  it("shows an accessible login error for invalid credentials", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(anonymousSession);
        }
        if (url === "/api/auth/login/" && method === "POST") {
          return jsonResponse(
            { detail: "Invalid username or password." },
            401,
          );
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/login" });

    await screen.findByRole("heading", { name: "Sign in" });
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: "lead" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "wrong" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Invalid username or password.",
    );
    fetchMock.mockRestore();
  });

  it("signs out and returns to the login page", async () => {
    let authenticated = true;
    let logoutCalled = false;

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        if (url === "/api/auth/session/") {
          return jsonResponse(
            authenticated ? authenticatedSession : anonymousSession,
          );
        }
        if (url === "/api/auth/logout/" && method === "POST") {
          logoutCalled = true;
          authenticated = false;
          return noContent();
        }
        if (url === "/api/health/") {
          return jsonResponse({ status: "ok", service: "metis-web" });
        }
        throw new Error(`Unexpected fetch: ${method} ${url}`);
      });

    renderWithProviders(<AppRoutes />, { route: "/" });

    expect(
      await screen.findByRole("heading", { name: "Dashboard" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));

    expect(
      await screen.findByRole("heading", { name: "Sign in" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(logoutCalled).toBe(true));
    fetchMock.mockRestore();
  });

  it("shows a retryable error when the session cannot be verified", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        jsonResponse({ detail: "Session lookup failed." }, 500),
      );

    renderWithProviders(<AppRoutes />, { route: "/" });

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not verify session");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    fetchMock.mockRestore();
  });
});
