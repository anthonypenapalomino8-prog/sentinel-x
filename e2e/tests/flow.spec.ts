import { expect, test } from "@playwright/test";

// UNVERIFIED: written but never executed (no browser available in the dev sandbox). Run against a live stack:
//   API on :8000 with SENTINEL_SCAN_ROOT containing E2E_SAMPLE_PATH, web on :3000.
const SAMPLE = process.env.E2E_SAMPLE_PATH ?? "/workspaces/vulnerable-python";

test("register, scan, prioritize and remediate", async ({ page }) => {
  const email = `e2e-${Date.now()}@example.com`;
  await page.goto("/login");
  await page.getByRole("button", { name: "Create a new organization" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel(/Password/).fill("e2e-password-123456");
  await page.getByLabel("Organization name").fill(`E2E ${Date.now()}`);
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByText("No scan data yet.")).toBeVisible();

  await page.getByRole("link", { name: "Assets and scans" }).click();
  await page.getByLabel("Asset name").fill("e2e-app");
  await page.getByRole("button", { name: "Register asset" }).click();
  await expect(page.getByRole("cell", { name: "e2e-app" })).toBeVisible();
  await page.getByLabel("Asset to scan").selectOption({ label: "e2e-app" });
  await page.getByLabel("Workspace path").fill(SAMPLE);
  await page.getByRole("checkbox", { name: "pip-audit" }).uncheck();
  await page.getByRole("button", { name: "Run scan" }).click();
  await expect(page.getByText("Last scan: before and after")).toBeVisible();

  await page.getByRole("link", { name: "Priorities" }).click();
  await page.getByRole("button", { name: /subprocess|MD5|eval/i }).first().click();
  await expect(page.getByText("Why this score")).toBeVisible();

  await page.getByRole("link", { name: "Findings" }).click();
  await page.getByRole("row").nth(1).click();
  await page.getByLabel("New status").selectOption("acknowledged");
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("acknowledged").first()).toBeVisible();

  await page.getByRole("link", { name: "AI analyst" }).click();
  await page.getByRole("button", { name: "Which vulnerabilities should we fix first?" }).click();
  await expect(page.getByText("awaiting human approval")).toBeVisible();
});

test("authorization is required before any external assessment", async ({ page }) => {
  // UNVERIFIED. Assumes a signed-in admin session (reuse the login steps above).
  await page.goto("/surface");
  await expect(page.getByRole("button", { name: "Register authorization" })).toBeDisabled();
  await page.getByLabel("Domain").fill("example.invalid");
  await page.getByLabel("Authorization statement").fill("I own this domain and authorize safe checks.");
  await page.getByRole("checkbox", { name: /I confirm I own this domain/ }).check();
  await expect(page.getByRole("button", { name: "Register authorization" })).toBeEnabled();
});
