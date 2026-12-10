import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import FeedPage from "./page";
import { getCves } from "@/lib/api";

vi.mock("@/lib/api", () => ({ getCves: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("feed pending-detail filter", () => {
  it("requests pending CVEs only after the user enables the toggle", async () => {
    vi.mocked(getCves).mockResolvedValue({ items: [], next_cursor: null });
    render(<FeedPage />);

    await waitFor(() => expect(getCves).toHaveBeenCalled());
    const firstParams = vi.mocked(getCves).mock.calls.at(-1)?.[0];
    expect(firstParams?.has("include_pending")).toBe(false);

    fireEvent.click(screen.getByLabelText("Include CVEs awaiting NVD details"));

    await waitFor(() => {
      const params = vi.mocked(getCves).mock.calls.at(-1)?.[0];
      expect(params?.get("include_pending")).toBe("true");
    });
  });
});
