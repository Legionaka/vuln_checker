import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import React from "react";
import FeedRow from "./FeedRow";

const pendingCve = {
  id: "CVE-2026-90000",
  title: null,
  summary: null,
  details_source: null,
  status: "unverified" as const,
  confidence: 0,
  cvss: { score: null, severity: null },
  epss: null,
  kev: false,
  source_count: 1,
  source_family_count: 1,
  updated_at: "2026-12-03T00:00:00Z",
};

describe("FeedRow pending CVE fallback", () => {
  afterEach(cleanup);

  it("shows the CVE ID and details-pending title", () => {
    render(<FeedRow item={pendingCve} />);
    expect(screen.getByText("CVE-2026-90000")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-90000 (details pending)")).toBeInTheDocument();
  });

  it("shows the NVD pending description when summary is unavailable", () => {
    render(<FeedRow item={pendingCve} />);
    expect(screen.getByText("Details are still being fetched from NVD.")).toBeInTheDocument();
  });

  it("shows no score yet when CVSS is unavailable", () => {
    render(<FeedRow item={pendingCve} />);
    expect(screen.getByText("No score yet")).toBeInTheDocument();
  });
});
