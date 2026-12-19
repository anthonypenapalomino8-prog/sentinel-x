import { test } from "@playwright/test";

// UNVERIFIED helper (no browser in the dev sandbox). Captures the README screenshots against a seeded demo stack:
//   python scripts/seed_demo.py && uvicorn app.main:app   |   npm run build && npm start
//   npx playwright test screenshots.spec.ts   -> writes ../docs/screenshots/*.png
const PAGES: [string, string][] = [["/", "overview"], ["/priorities", "priorities"], ["/graph", "risk-graph"], ["/findings", "findings"], ["/projects", "projects"], ["/surface", "attack-surface"], ["/analyst", "ai-analyst"]];

test("capture screenshots", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/login");
  await page.getByLabel("Email").fill("admin@northwind.demo");
  await page.getByLabel("Password").fill("demo-password-123456");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL("/");
  for (const [path, name] of PAGES) {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    if (path === "/priorities") await page.getByRole("button", { expanded: false }).first().click();
    await page.screenshot({ path: `../docs/screenshots/${name}.png` });
  }
});
