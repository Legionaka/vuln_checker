import { expect, test } from "@playwright/test";

const widths = [375, 768, 1280];

for (const width of widths) {
  test(`production typography metrics at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/");
    await page.locator(".feed-row").first().waitFor();
    const cvePath = await page.locator(".feed-row").first().getAttribute("href");
    expect(cvePath).toBeTruthy();
    await page.goto(cvePath!);
    await page.locator(".cve-heading h1").waitFor();
    const metrics = await page.evaluate(async () => {
      await document.fonts.ready;
      const body = getComputedStyle(document.body);
      const heading = getComputedStyle(document.querySelector(".cve-heading h1")!);
      const sectionTitle = getComputedStyle(document.querySelector(".detail-section h2")!);
      const identifier = getComputedStyle(document.querySelector(".identifier")!);
      return {
        bodyFont: body.fontFamily,
        bodySize: body.fontSize,
        headingFont: heading.fontFamily,
        headingSize: heading.fontSize,
        sectionTitleFont: sectionTitle.fontFamily,
        sectionTitleSize: sectionTitle.fontSize,
        identifierFont: identifier.fontFamily,
        identifierSize: identifier.fontSize,
        interLoaded: document.fonts.check('16px "Inter"'),
        cormorantLoaded: document.fonts.check('48px "Cormorant Garamond"'),
        jetbrainsLoaded: document.fonts.check('14px "JetBrains Mono"'),
      };
    });
    console.log(`TYPE_METRICS ${width}: ${JSON.stringify(metrics)}`);
    expect(metrics.bodyFont.toLowerCase()).toContain("inter");
    expect(metrics.bodySize).toBe("16px");
    expect(metrics.headingFont.toLowerCase()).toContain("cormorant");
    expect(metrics.headingSize).toBe(width < 768 ? "32px" : "48px");
    expect(["28px", "36px"]).toContain(metrics.sectionTitleSize);
    expect(metrics.sectionTitleFont.toLowerCase()).toContain("cormorant");
    expect(metrics.identifierFont.toLowerCase()).toContain("jetbrains");
    expect(metrics.identifierSize).toBe("14px");
    expect(metrics.interLoaded).toBe(true);
    expect(metrics.cormorantLoaded).toBe(true);
    expect(metrics.jetbrainsLoaded).toBe(true);
  });
}
