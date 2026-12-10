import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import Filters from "./Filters";

describe("verification filters", () => {
  afterEach(cleanup);

  it("shows the active filter count and a pressed state for selected statuses", () => {
    render(<Filters selected={["patched", "disputed"]} onToggle={vi.fn()} severity="" onSeverity={vi.fn()} kev={false} onKev={vi.fn()} minEpss="" onMinEpss={vi.fn()} includePending={false} onIncludePending={vi.fn()} />);
    expect(screen.getByText("Filters (2)")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Patched/ })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: /Unverified/ })).toHaveAttribute("aria-pressed", "false");
  });
});
