import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import ChangelogPage from "./page";
import { getChangelog, getRuleReevaluations } from "@/lib/api";

vi.mock("@/lib/api", () => ({
  getChangelog: vi.fn().mockResolvedValue({
    items: [{
      id: 12,
      cve_id: "CVE-2026-90001",
      old_status: "patched",
      new_status: "vendor_confirmed",
      rule_id: "r3_vendor_advisory",
      rule_version: "1",
      reason: "evidence_withdrawn",
      evidence: [],
      confidence: 72,
      created_at: "2026-12-05T10:00:00Z",
    }],
    next_cursor: null,
  }),
  getRuleReevaluations: vi.fn().mockResolvedValue({ items: [] }),
}));

describe("Changelog page", () => {
  afterEach(cleanup);

  it("explains a downgrade and links the affected CVE", async () => {
    render(<ChangelogPage />);
    expect(await screen.findByText("Patched changed to Vendor-confirmed: an advisory was withdrawn.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CVE-2026-90001" })).toHaveAttribute("href", "/cve/CVE-2026-90001");
  });

  it("shows an initial-load error without also claiming there are no changes", async () => {
    vi.mocked(getChangelog)
      .mockRejectedValueOnce(new Error("Changelog API unavailable"))
      .mockResolvedValueOnce({ items: [], next_cursor: null });
    render(<ChangelogPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Changelog API unavailable");
    expect(screen.queryByText("No status changes have been recorded.")).not.toBeInTheDocument();
    screen.getByRole("button", { name: "Try again" }).click();
    expect(await screen.findByText("No status changes have been recorded.")).toBeInTheDocument();
  });

  it("loads rule re-evaluations only when requested and groups by rule set", async () => {
    vi.mocked(getRuleReevaluations).mockResolvedValue({ items: [{
      kind: "rule_re_evaluation", id: 9, rule_version: "3", day: "2026-12-06", count: 15950,
      created_at: "2026-12-06T22:06:00Z", rule_ids: ["r1_initial", "r4_fixed_version"],
    }] });
    render(<ChangelogPage />);
    const toggle = await screen.findByRole("button", { name: "Show rule re-evaluations" });
    expect(getRuleReevaluations).not.toHaveBeenCalled();
    toggle.click();
    expect(await screen.findByText("Verification rules updated. 15,950 CVEs re-evaluated.")).toBeInTheDocument();
    expect(screen.queryByText(/rule_change/)).not.toBeInTheDocument();
    const details = screen.getByText(/r4_fixed_version/).closest("details");
    expect(details).not.toHaveAttribute("open");
    screen.getByText("Rule-set details").click();
    expect(details).toHaveAttribute("open");
  });
});
