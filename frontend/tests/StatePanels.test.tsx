import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import {
  EmptyState,
  ErrorState,
  LoadingState,
} from "../src/components/ui/StatePanels";

describe("state panels", () => {
  it("announces loading state", () => {
    render(<LoadingState label="Loading evidence…" />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading evidence…");
  });

  it("announces errors and invokes retry", () => {
    const onRetry = vi.fn();
    render(
      <ErrorState title="Request failed" message="Try again." onRetry={onRetry} />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Request failed");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it("renders empty state guidance", () => {
    render(<EmptyState title="Nothing here" description="Add a record." />);
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    expect(screen.getByText("Add a record.")).toBeInTheDocument();
  });
});
