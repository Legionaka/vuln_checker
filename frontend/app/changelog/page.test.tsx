import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import React from "react";
import ChangelogPage from "./page";

vi.mock("@/lib/api", () => ({
  getChangelog: vi.fn().mockResolvedValue({
    items: [{
      id: 12,
      cve_id: "CVE-2026-90001",
      old_status: "patched",
      new_status: "vendor_confirmed",
      rule_id: "r3_vendor_advisory",
      reason: "evidence_withdrawn",
      evidence: [],
      confidence: 72,
      created_at: "2026-12-05T10:00:00Z",
    }],
    next_cursor: null,
  }),
}));

describe("Changelog page", () => {
  afterEach(cleanup);

  it("explains a downgrade and links the affected CVE", async () => {
    render(<ChangelogPage />);
    expect(await screen.findByText("Patched changed to Vendor-confirmed: an advisory was withdrawn.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CVE-2026-90001" })).toHaveAttribute("href", "/cve/CVE-2026-90001");
  });
});
