import { expect, test, type Page } from "@playwright/test";
import { mkdir } from "node:fs/promises";
import path from "node:path";

const cveId = "CVE-2026-99939";
const widths = [375, 768, 1280];
const screenshotDir = path.resolve(__dirname, "../../docs/screenshots");

async function tabUntilFocused(page: Page, selector: ReturnType<Page["locator"]>, attempts = 30): Promise<void> {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (await selector.evaluate((el) => el === document.activeElement).catch(() => false)) return;
    await page.keyboard.press("Tab");
  }
  await expect(selector).toBeFocused();
}

async function axe(page: Page, label: string): Promise<void> {
  await page.addScriptTag({ path: require.resolve("axe-core/axe.min.js") });
  const result = await page.evaluate(async () => {
    // Run all axe rules and explicitly enable color contrast.
    // @ts-expect-error axe is injected by addScriptTag.
    return window.axe.run(document, { rules: { "color-contrast": { enabled: true } } });
  });
  const axeResult = result as { violations: Array<{ id: string; impact: string | null; description: string; nodes: Array<{ target: string[] }> }> };
  const violations = axeResult.violations.map((v) => ({ id: v.id, impact: v.impact, description: v.description, nodes: v.nodes.map((n) => n.target) }));
  console.log(`AXE ${label}: ${JSON.stringify({ violations: violations.length, details: violations })}`);
  expect(violations, `${label} axe violations`).toEqual([]);
}

const pages = [
  { name: "feed", path: "/", ready: "Vulnerabilities, with their proof" },
  { name: "cve", path: `/cve/${cveId}`, ready: cveId },
  { name: "sources", path: "/sources", ready: "Sources and their status" },
  { name: "changelog", path: "/changelog", ready: "Verification changelog" },
];

for (const entry of pages) {
  for (const width of widths) {
    test(`${entry.name} at ${width}px: keyboard and axe checks`, async ({ page }) => {
      await mkdir(screenshotDir, { recursive: true });
      await page.setViewportSize({ width, height: 900 });
      await page.goto(entry.path);
      await page.waitForLoadState("networkidle");
      await expect(page.locator(".mobile-menu[open]")).toHaveCount(0);
      if (entry.name === "cve") {
        await expect(page.getByText(entry.ready, { exact: true }).first()).toBeVisible({ timeout: 30_000 });
      } else {
        await expect(page.getByRole("heading", { name: entry.ready }).first()).toBeVisible({ timeout: 30_000 });
      }
      if (entry.name === "feed") {
        const search = page.getByRole("searchbox", { name: "Search CVE ID, product or vendor" });
        await expect(search).toBeVisible();
        await tabUntilFocused(page, search);
        await page.keyboard.type("CVE-2026-99939");
        await expect(page.getByRole("link", { name: /CVE-2026-99939/ }).first()).toBeVisible();
        await page.keyboard.press("Control+A");
        await page.keyboard.press("Backspace");
        if (width < 768) await page.getByText("Filters (0)").click();
        const statusFilter = page.getByRole("button", { name: /Unverified/ });
        await tabUntilFocused(page, statusFilter);
        await page.keyboard.press("Space");
        await expect(statusFilter).toHaveAttribute("aria-pressed", "true");
        await page.keyboard.press("Space");
        await expect(statusFilter).toHaveAttribute("aria-pressed", "false");
        if (width < 768) await page.getByText("Filters (0)").click();
        await expect(page.getByRole("region", { name: "Vulnerability feed" })).toHaveAttribute("aria-busy", "false", { timeout: 30_000 });
        const row = page.locator("a.feed-row").first();
        await tabUntilFocused(page, row);
        await expect(row).toBeFocused();
        await expect(row).toBeVisible();
        const focusStyle = await row.evaluate((el) => ({ outline: getComputedStyle(el).outlineStyle, shadow: getComputedStyle(el).boxShadow }));
        expect(focusStyle.outline !== "none" || focusStyle.shadow !== "none").toBe(true);
      } else {
        let navLink;
        const desktopNav = page.getByRole("navigation", { name: "Main navigation" });
        if (await desktopNav.isVisible()) {
          navLink = desktopNav.getByRole("link", { name: "Feed" });
        } else {
          const menu = page.getByText("Menu", { exact: true });
          await tabUntilFocused(page, menu);
          await expect(menu).toBeFocused();
          await page.keyboard.press("Enter");
          navLink = page.getByRole("navigation", { name: "Mobile main navigation" }).getByRole("link", { name: "Feed" });
        }
        await tabUntilFocused(page, navLink);
        await expect(navLink).toBeFocused();
        await expect(navLink).toBeVisible();
        const outline = await navLink.evaluate((el) => getComputedStyle(el).outlineStyle);
        expect(outline).not.toBe("none");
      }
      await axe(page, `${entry.name}-${width}`);
      await page.screenshot({ path: path.join(screenshotDir, `${entry.name}-${width}.png`), fullPage: true });
    });
  }
}
