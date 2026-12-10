import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import axe from "axe-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import React from "react";
import FeedPage from "./page";
import CvePage from "./cve/[id]/page";
import SourcesPage from "./sources/page";
import ChangelogPage from "./changelog/page";
import { getChangelog, getCve, getCveEvents, getCves, getSources } from "@/lib/api";

vi.mock("@/lib/api", () => ({
  getChangelog: vi.fn(),
  getCve: vi.fn(),
  getCveEvents: vi.fn(),
  getCves: vi.fn(),
  getSources: vi.fn(),
}));

const emptyFeed = { items: [], next_cursor: null };
const cveDetail = {
  id: "CVE-2026-90003",
  title: "Example vulnerability",
  summary: "An example description.",
  details_source: null,
  status: "corroborated" as const,
  confidence: 72,
  cvss: { score: 7.5, severity: "high" },
  epss: 0.4,
  kev: false,
  source_count: 2,
  source_family_count: 2,
  updated_at: "2026-12-05T00:00:00Z",
  affected: [],
  fixed_versions: [],
  advisories: [],
  sources: [],
  rule: { rule_id: "r2_two_sources", explanation: "Two source families report this CVE." },
  links: [],
};

async function expectNoAxeViolations(): Promise<void> {
  const results = await axe.run(document, {
    rules: { "color-contrast": { enabled: false } },
  });
  expect(results.violations.map(({ id, help }) => `${id}: ${help}`)).toEqual([]);
}

describe("page accessibility", () => {
  beforeEach(() => {
    document.documentElement.lang = "en";
    document.title = "VulnWatch accessibility test";
    vi.mocked(getChangelog).mockResolvedValue({ items: [], next_cursor: null });
    vi.mocked(getCve).mockResolvedValue(cveDetail);
    vi.mocked(getCveEvents).mockResolvedValue([]);
    vi.mocked(getCves).mockResolvedValue(emptyFeed);
    vi.mocked(getSources).mockResolvedValue({ items: [] });
  });
  afterEach(() => { cleanup(); vi.clearAllMocks(); });

  it("has no axe violations on the feed", async () => {
    render(<FeedPage />);
    await screen.findByText("No results yet.");
    await expectNoAxeViolations();
  });

  it("has no axe violations on a CVE page", async () => {
    render(<CvePage params={Promise.resolve({ id: cveDetail.id })} />);
    await screen.findByRole("heading", { name: cveDetail.title });
    await expectNoAxeViolations();
  });

  it("has no axe violations on the Sources page", async () => {
    render(<SourcesPage />);
    await screen.findByText("No sources are configured yet.");
    await expectNoAxeViolations();
  });

  it("has no axe violations on the Changelog page", async () => {
    render(<ChangelogPage />);
    await screen.findByText("No status changes have been recorded.");
    await expectNoAxeViolations();
  });
});
