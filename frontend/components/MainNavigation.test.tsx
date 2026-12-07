import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import MainNavigation from "./MainNavigation";
import MobileMenu from "./MobileMenu";

vi.mock("next/navigation", () => ({ usePathname: () => "/sources" }));

describe("current-page navigation", () => {
  afterEach(cleanup);

  it("marks the current destination visibly on desktop and mobile", () => {
    render(<><MainNavigation /><MobileMenu /></>);
    const currentLinks = screen.getAllByRole("link", { name: "Sources" });
    expect(currentLinks).toHaveLength(2);
    currentLinks.forEach((link) => {
      expect(link).toHaveAttribute("aria-current", "page");
      expect(link).toHaveClass("nav-link-current");
    });
    expect(screen.getByText("Menu").closest("details")).not.toHaveAttribute("open");
  });
});
