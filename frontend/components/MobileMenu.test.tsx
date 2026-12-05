import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import React from "react";
import MobileMenu from "./MobileMenu";

describe("mobile navigation", () => {
  afterEach(cleanup);

  it("uses a native disclosure to reveal the primary links", () => {
    render(<MobileMenu />);
    const menu = screen.getByText("Menu").closest("details");
    expect(menu).not.toBeNull();
    (menu as HTMLDetailsElement).open = true;
    expect(screen.getByRole("navigation", { name: "Mobile main navigation" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sources" })).toHaveAttribute("href", "/sources");
  });
});
