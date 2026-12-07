import { describe, expect, it } from "vitest";
import { formatUtcDate } from "./dates";

describe("formatUtcDate", () => {
  it("formats dates in the requested UTC format regardless of input offset", () => {
    expect(formatUtcDate("2026-12-06T22:06:00+02:00")).toBe("6 Dec 2026, 20:06 UTC");
  });

  it("returns a stable fallback for missing or invalid dates", () => {
    expect(formatUtcDate(null)).toBe("Not available");
    expect(formatUtcDate("invalid")).toBe("Not available");
  });
});
