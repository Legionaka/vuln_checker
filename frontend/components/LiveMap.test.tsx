import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import LiveMap from "./LiveMap";
import { getLiveBundle, getLiveCountry, getLiveSignals } from "@/lib/api";
import type { LiveBundle } from "@/lib/api";

vi.mock("@/lib/api", () => ({
  getLiveBundle: vi.fn(),
  getLiveCountry: vi.fn(),
  getLiveSignals: vi.fn().mockResolvedValue({ items: [], demo_data: false }),
  getLiveStreamUrl: vi.fn(() => "http://localhost:8000/api/v1/live/stream"),
}));

const fixture: LiveBundle = {
  sources: [
    {
      source: "cloudflare_radar",
      name: "Cloudflare Radar",
      state: "live",
      state_label: "live",
      last_attempt_at: "2026-12-07T12:00:00Z",
      last_updated: "2026-12-07T12:00:00Z",
      data_published_at: "2026-12-07T12:00:00Z",
      age_seconds: 4,
      attribution: "Source: Cloudflare Radar",
      licence: "CC BY-NC 4.0; non-commercial use only",
    },
    {
      source: "abusech",
      name: "abuse.ch",
      state: "offline",
      state_label: "Not checked yet",
      last_attempt_at: null,
      last_updated: null,
      data_published_at: null,
      age_seconds: null,
      attribution: "Source: abuse.ch",
      licence: "Community API fair use",
    },
  ],
  hotspots: [{
    country: "DE",
    value: 18,
    unit: "share_percent",
    latest_at: new Date().toISOString(),
    top_type: "application_layer",
  }],
  signals: [],
  window: "1h",
  unit: "share_percent",
  legend: "Larger points mean a bigger share of observed attack traffic toward that country.",
  demo_data: true,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("LiveMap", () => {
  it("labels demo mode, explains share values, and opens and closes a country", async () => {
    vi.mocked(getLiveBundle).mockResolvedValue(fixture);
    vi.mocked(getLiveSignals).mockResolvedValue({ items: [], demo_data: true });
    vi.mocked(getLiveCountry).mockResolvedValue({
      country: "DE",
      value: 18,
      unit: "share_percent",
      latest_at: new Date().toISOString(),
      top_type: "application_layer",
      by_type: [{ type: "application_layer", value: 18, unit: "share_percent" }],
      signals: [],
      demo_data: true,
    });
    render(<LiveMap initialData={fixture} />);

    expect(screen.getByText(/Demo data/)).toBeInTheDocument();
    expect(screen.getByText(/Each percentage uses that layer's observed traffic as its denominator/)).toBeInTheDocument();
    expect(screen.getByText(/Data up to 7 Dec 2026, 12:00 UTC/)).toBeInTheDocument();
    expect(screen.getByText(/Radar reports its top target locations only/)).toBeInTheDocument();
    expect(screen.getByText("Not checked yet")).toBeInTheDocument();
    expect(screen.getByLabelText("Observation window")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cloudflare Radar" })).toHaveAttribute("aria-pressed", "false");
    expect(screen.queryByText("Not checked yet, Not checked yet")).not.toBeInTheDocument();
    const germany = screen.getByRole("button", {
      name: "Germany, 18.0 percent of observed attack traffic. Open details.",
    });
    expect(germany.querySelector(".point-hit")).toHaveAttribute("r", "30");
    fireEvent.click(germany);
    expect(await screen.findByRole("heading", { name: "Germany" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.getByText("Select a point on the map to see its observations and signals.")).toBeInTheDocument();
  });

  it("shows the no-data state without inventing a country point", async () => {
    vi.mocked(getLiveBundle).mockResolvedValue({ ...fixture, hotspots: [], signals: [], demo_data: false });
    const { container } = render(
      <LiveMap initialData={{ ...fixture, hotspots: [], signals: [], demo_data: false }} />,
    );
    expect(await screen.findByText("No data for this window.")).toBeInTheDocument();
    expect(container.querySelectorAll(".map-point")).toHaveLength(0);
  });

  it("loads signals for the selected source chip", async () => {
    vi.mocked(getLiveBundle).mockResolvedValue(fixture);
    render(<LiveMap initialData={fixture} />);
    fireEvent.click(screen.getByRole("button", { name: "abuse.ch" }));
    await waitFor(() => expect(getLiveBundle).toHaveBeenCalledWith("1h", "abusech"));
  });

  it("does not render missing-CVE placeholders or link demo references", () => {
    const signal = {
      id: 42, title: "Simulated observation toward Germany", signal_type: "scanner_activity",
      target_country: "DE", cve_id: null, reference_url: "https://example.invalid/demo-reference",
      source: "demo_signals", source_name: "Demo Signals", attribution: "Simulated data for demonstration",
      observed_at: "2026-12-07T12:00:00Z", age_seconds: 12,
    };
    render(<LiveMap initialData={{ ...fixture, signals: [signal] }} />);
    expect(screen.queryByText("No CVE linked")).not.toBeInTheDocument();
    expect(screen.getByText(/Simulated reference/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Source entry" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Simulated data for demonstration" })).not.toBeInTheDocument();
  });
});
