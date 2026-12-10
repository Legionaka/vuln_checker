import { expect, test } from "@playwright/test";
import { mkdir } from "node:fs/promises";
import path from "node:path";

const screenshotDir = path.resolve(__dirname, "../../docs/screenshots");

test("capture requested real-data viewport crops", async ({ page }) => {
  await mkdir(screenshotDir, { recursive: true });

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/live");
  await expect(page.getByRole("heading", { name: "Live threats" })).toBeVisible();
  await expect(page.locator(".demo-ribbon")).toHaveCount(0);
  await expect(page.locator(".live-source-list")).toContainText("Cloudflare Radar", {
    timeout: 30_000,
  });
  await expect(page.getByText("Demo Radar", { exact: true })).toHaveCount(0);
  await page.getByLabel("Observation window").selectOption("24h");
  const desktopPoint = page.locator(".map-point").first();
  await expect(desktopPoint).toBeVisible();
  await desktopPoint.click();
  await expect(page.locator(".detail-title-row h3")).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: path.join(screenshotDir, "live-1280x900-country-selected.png"),
    fullPage: false,
    animations: "disabled",
  });

  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/live");
  await expect(page.getByRole("heading", { name: "Live threats" })).toBeVisible();
  await expect(page.locator(".demo-ribbon")).toHaveCount(0);
  await expect(page.getByText("Demo Radar", { exact: true })).toHaveCount(0);
  await page.getByLabel("Observation window").selectOption("24h");
  await expect(page.locator(".map-point").first()).toBeVisible({ timeout: 30_000 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: path.join(screenshotDir, "live-375x812-top.png"),
    fullPage: false,
    animations: "disabled",
  });
  const mobilePoint = page.locator(".map-point").first();
  await expect(mobilePoint).toBeVisible({ timeout: 30_000 });
  await mobilePoint.click();
  const details = page.locator(".map-details");
  await expect(details.locator(".detail-title-row h3")).toBeVisible();
  const breakdownRows = details.locator(".type-breakdown li");
  const firstBreakdownChildren = breakdownRows.first().locator(":scope > span");
  const verticalEdges = await firstBreakdownChildren.evaluateAll((spans) =>
    spans.map((span) => {
      const rect = span.getBoundingClientRect();
      return { top: rect.top, bottom: rect.bottom };
    }),
  );
  expect(verticalEdges[1].top).toBeGreaterThanOrEqual(verticalEdges[0].bottom - 1);
  expect(verticalEdges[2].top).toBeGreaterThanOrEqual(verticalEdges[1].bottom - 1);
  await details.scrollIntoViewIfNeeded();
  await page.screenshot({
    path: path.join(screenshotDir, "live-375x812-details-open.png"),
    fullPage: false,
    animations: "disabled",
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Vulnerabilities, with their proof" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Vulnerability feed" })).toHaveAttribute(
    "aria-busy",
    "false",
    { timeout: 30_000 },
  );
  await page.setViewportSize({ width: 375, height: 812 });
  await expect(page.getByRole("region", { name: "Vulnerability feed" })).toHaveAttribute(
    "aria-busy",
    "false",
    { timeout: 30_000 },
  );
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({
    path: path.join(screenshotDir, "feed-375x812-top.png"),
    fullPage: false,
    animations: "disabled",
  });

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/sources");
  await expect(page.getByRole("heading", { name: "Sources and their status" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Configured source health records" })).toBeVisible({
    timeout: 30_000,
  });
  await expect(page.locator(".source-entry h2").first()).toBeVisible();
  await page.screenshot({
    path: path.join(screenshotDir, "sources-1280x900.png"),
    fullPage: false,
    animations: "disabled",
  });
});
