import { expect, test, type Page } from "@playwright/test";
import { mkdir } from "node:fs/promises";
import path from "node:path";

const screenshotDir = path.resolve(__dirname, "../../docs/screenshots");
const widths = [375, 768, 1280];

async function axe(page: Page, label: string): Promise<void> {
  await page.addScriptTag({ path: require.resolve("axe-core/axe.min.js") });
  const result = await page.evaluate(async () => {
    // @ts-expect-error axe is injected by addScriptTag.
    return window.axe.run(document, { rules: { "color-contrast": { enabled: true } } });
  });
  const axeResult = result as {
    violations: Array<{
      id: string;
      impact: string | null;
      nodes: Array<{ target: string[] }>;
    }>;
  };
  const violations = axeResult.violations.map((item) => ({
    id: item.id,
    impact: item.impact,
    targets: item.nodes.map((node) => node.target),
  }));
  console.log(`AXE ${label}: ${JSON.stringify({ violations: violations.length, details: violations })}`);
  expect(violations).toEqual([]);
}

for (const width of widths) {
  test(`live page at ${width}px: demo, keyboard map and axe`, async ({ page }) => {
    await mkdir(screenshotDir, { recursive: true });
    if (process.env.PLAYWRIGHT_REWRITE_API === "true") {
      await page.route("http://localhost:8000/**", async (route) => {
        const url = new URL(route.request().url());
        url.hostname = "api";
        await route.continue({ url: url.toString() });
      });
    }
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/live");
    await expect(page.locator(".mobile-menu[open]")).toHaveCount(0);
    await expect(page.locator(".nextjs-portal")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Live threats" })).toBeVisible();
    await expect(page.getByText("Demo data · Simulated observations and signals")).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByText("Not checked yet, Not checked yet")).toHaveCount(0);
    await expect(page.locator(".map-point").first()).toBeVisible();

    const germany = page.getByRole("button", { name: /Germany, .*percent of observed attack traffic/ });
    await expect(germany).toBeVisible();
    await germany.focus();
    await expect(germany).toBeFocused();
    const outline = await germany.evaluate((element) => getComputedStyle(element).outlineStyle);
    expect(outline).not.toBe("none");
    await page.keyboard.press("Space");
    await expect(page.getByRole("heading", { name: "Germany" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByText("Select a point on the map to see its observations and signals.")).toBeVisible();

    await axe(page, `live-${width}`);
    await page.screenshot({ path: path.join(screenshotDir, `live-${width}.png`), fullPage: true });

    await germany.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Germany" })).toBeVisible();
    await axe(page, `live-detail-${width}`);
    await page.screenshot({ path: path.join(screenshotDir, `live-detail-${width}.png`), fullPage: true });
  });
}
