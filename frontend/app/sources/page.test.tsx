import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import SourcesPage from "./page";
import { getSources } from "@/lib/api";

vi.mock("@/lib/api", () => ({
  getSources: vi.fn().mockResolvedValue({
    items: [{
      source: "future-source",
      name: "Future source",
      family: "advisory",
      state: "offline",
      state_label: "Not checked yet",
      last_attempt_at: null,
      last_success_at: null,
      data_published_at: null,
      poll_interval_seconds: 3600,
      attribution: "Source: Future source",
      licence: "CC0",
      last_error: null,
      age_seconds: null,
    }],
  }),
}));

describe("Sources page", () => {
  afterEach(cleanup);

  it("shows never-run sources as not checked yet", async () => {
    render(<SourcesPage />);
    expect(await screen.findByText("— Not checked yet")).toBeInTheDocument();
    expect(screen.getByText("Last checked").nextElementSibling).toHaveTextContent("Not available");
  });

  it("offers a retry when loading source status fails", async () => {
    vi.mocked(getSources).mockRejectedValueOnce(new Error("Source API unavailable"));
    render(<SourcesPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Source API unavailable");
    await screen.findByRole("button", { name: "Try again" }).then((button) => button.click());
    expect(await screen.findByRole("heading", { name: "Sources and their status" })).toBeInTheDocument();
  });
});
