import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import CvePage from "./page";
import { fixedVersionLabel } from "@/lib/fixedVersions";
import { getCve, getCveEvents } from "@/lib/api";

vi.mock("@/lib/api", () => ({ getCve: vi.fn(), getCveEvents: vi.fn() }));

describe("CVE detail pending-data fallbacks", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("shows a pending title, NVD description and no-score label", async () => {
    vi.mocked(getCve).mockResolvedValue({
      id: "CVE-2026-90001",
      title: null,
      summary: null,
      details_source: null,
      status: "unverified",
      confidence: 0,
      cvss: { score: null, severity: null },
      epss: null,
      kev: false,
      source_count: 1,
      source_family_count: 1,
      updated_at: "2026-12-05T00:00:00Z",
      affected: [],
      fixed_versions: [],
      advisories: [],
      sources: [],
      rule: null,
      links: [],
    });
    vi.mocked(getCveEvents).mockResolvedValue([]);

    const params = Promise.resolve({ id: "CVE-2026-90001" });
    render(<CvePage params={params} />);

    expect(
      await screen.findByRole("heading", { name: "CVE-2026-90001 (details pending)" }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByText("Details are still being fetched from NVD.")).toBeInTheDocument(),
    );
    expect(screen.getByText("No score yet")).toBeInTheDocument();
  });

  it("allows retrying a failed CVE detail request", async () => {
    vi.mocked(getCve)
      .mockRejectedValueOnce(new Error("CVE API unavailable"))
      .mockResolvedValueOnce({
        id: "CVE-2026-90002",
        title: null,
        summary: null,
        details_source: null,
        status: "unverified",
        confidence: 0,
        cvss: { score: null, severity: null },
        epss: null,
        kev: false,
        source_count: 0,
        source_family_count: 0,
        updated_at: "2026-12-05T00:00:00Z",
        affected: [],
        fixed_versions: [],
        advisories: [],
        sources: [],
        rule: null,
        links: [],
      });
    vi.mocked(getCveEvents).mockResolvedValue([]);

    const params = Promise.resolve({ id: "CVE-2026-90002" });
    render(<CvePage params={params} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("CVE API unavailable");
    screen.getByRole("button", { name: "Try again" }).click();
    expect(await screen.findByRole("heading", { name: "CVE-2026-90002 (details pending)" })).toBeInTheDocument();
  });

  it("attributes interim details to the eligible advisory source", async () => {
    vi.mocked(getCve).mockResolvedValue({
      id: "CVE-2026-90003",
      title: "Reviewed advisory title.",
      summary: "Reviewed advisory title. Full description from the advisory.",
      details_source: "GitHub Security Advisories",
      status: "vendor_confirmed",
      confidence: 60,
      cvss: { score: null, severity: null },
      epss: null,
      kev: false,
      source_count: 1,
      source_family_count: 1,
      updated_at: "2026-12-05T00:00:00Z",
      affected: [],
      fixed_versions: [],
      advisories: [],
      sources: [],
      rule: null,
      links: [],
    });
    vi.mocked(getCveEvents).mockResolvedValue([]);

    render(<CvePage params={Promise.resolve({ id: "CVE-2026-90003" })} />);

    expect(await screen.findByRole("heading", { name: "Reviewed advisory title." })).toBeInTheDocument();
    expect(screen.getByText("Details supplied by GitHub Security Advisories while NVD data is pending."))
      .toBeInTheDocument();
  });
});

describe("fixed version labels", () => {
  it("formats package versions and short commit hashes", () => {
    expect(fixedVersionLabel({ package: "example", version: "2.4.1" }).label).toBe("example, 2.4.1");
    expect(fixedVersionLabel({ version: "91a5c01bb8e909ef32a164e894bf8d31cb8c703a", source: "osv", url: "https://example.invalid/commit" })).toEqual({
      label: "Fixed in commit 91a5c01 (OSV)",
      url: "https://example.invalid/commit",
    });
  });
});
