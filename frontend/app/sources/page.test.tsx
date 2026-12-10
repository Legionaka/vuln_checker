import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SourcesPage from "./page";
import { getSources } from "@/lib/api";

vi.mock("@/lib/api", () => ({ getSources: vi.fn() }));

describe("Sources page terms links", () => {
  afterEach(() => { cleanup(); vi.clearAllMocks(); vi.restoreAllMocks(); });

  beforeEach(() => {
    vi.spyOn(Date, "now").mockReturnValue(new Date("2026-12-08T12:00:00Z").getTime());
  });

  it("shows public source terms and keeps internal ids secondary", async () => {
    vi.mocked(getSources).mockResolvedValue({ items: [{
      source: "cisa_kev", name: "CISA KEV", family: "catalogue", state: "live", state_label: "Live",
      last_attempt_at: "2026-12-06T22:06:00Z", last_success_at: "2026-12-06T22:06:00Z",
      data_published_at: "2026-12-06T17:52:00Z", poll_interval_seconds: 21600,
      last_failure_at: "2026-12-07T12:00:00Z", last_failure_reason: "ConnectError",
      attribution: "Source: CISA KEV", licence: "CC0 1.0", last_error: null, age_seconds: 0,
    }] });
    render(<SourcesPage />);
    const terms = await screen.findByRole("link", { name: "Official terms and source documentation" });
    expect(terms).toHaveAttribute("href", "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt");
    expect(screen.getByText("Data up to 17:52 UTC")).toBeInTheDocument();
    expect(screen.getByText("cisa_kev").tagName).toBe("SMALL");
    expect(await screen.findByText(/Last failure: ConnectError/)).toBeInTheDocument();
  });

  it("hides failures older than seven days", async () => {
    vi.mocked(getSources).mockResolvedValue({ items: [{
      source: "cisa_kev", name: "CISA KEV", family: "catalogue", state: "live", state_label: "Live",
      last_attempt_at: "2026-12-06T22:06:00Z", last_success_at: "2026-12-06T22:06:00Z",
      data_published_at: null, poll_interval_seconds: 21600,
      last_failure_at: "2026-11-30T11:59:59Z", last_failure_reason: "ConnectError",
      attribution: "Source: CISA KEV", licence: "CC0 1.0", last_error: null, age_seconds: 0,
    }] });
    render(<SourcesPage />);
    await screen.findByRole("link", { name: "Official terms and source documentation" });
    expect(screen.queryByText(/Last failure:/)).not.toBeInTheDocument();
  });
});
