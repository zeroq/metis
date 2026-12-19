import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ConfirmDialog } from "../src/components/ConfirmDialog";
import {
  EmptyState,
  ErrorState,
  InlineAlert,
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

  it("renders inline alerts", () => {
    render(<InlineAlert message="Permission denied." />);
    expect(screen.getByRole("alert")).toHaveTextContent("Permission denied.");
  });
});

describe("ConfirmDialog", () => {
  it("renders an accessible modal and cancels on Escape", () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();
    render(
      <ConfirmDialog
        open
        title="Archive engagement"
        description="This archives the engagement."
        confirmLabel="Archive engagement"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "Archive engagement" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAccessibleDescription(
      "This archives the engagement.",
    );
    expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledOnce();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("traps focus between dialog actions", () => {
    render(
      <ConfirmDialog
        open
        title="Delete scope rule"
        confirmLabel="Delete rule"
        onConfirm={() => undefined}
        onCancel={() => undefined}
      />,
    );

    const cancel = screen.getByRole("button", { name: "Cancel" });
    const confirm = screen.getByRole("button", { name: "Delete rule" });
    cancel.focus();
    fireEvent.keyDown(window, { key: "Tab", shiftKey: true });
    expect(confirm).toHaveFocus();
    fireEvent.keyDown(window, { key: "Tab" });
    expect(cancel).toHaveFocus();
  });
});
