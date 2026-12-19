import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";

import type { SessionInfo } from "../src/types/api";

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export const sessionUser = {
  id: 1,
  username: "lead",
  email: "lead@example.test",
  first_name: "Engagement",
  last_name: "Lead",
  is_staff: false,
  is_superuser: false,
};

export const authenticatedSession: SessionInfo = {
  authenticated: true,
  user: sessionUser,
};

export const anonymousSession: SessionInfo = {
  authenticated: false,
  user: null,
};

export function renderWithProviders(
  ui: ReactElement,
  { route = "/" }: { route?: string } = {},
) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, staleTime: 0, gcTime: 0 },
      mutations: { retry: false },
    },
  });
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
      </QueryClientProvider>,
    ),
  };
}
