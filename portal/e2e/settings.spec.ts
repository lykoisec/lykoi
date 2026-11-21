// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { fakeApi } from "./fake-api";
import { NOW } from "./fixtures";

async function open(page: Page, path: string, scopes?: string[]) {
  await page.clock.setFixedTime(NOW);
  await fakeApi(page, { signedIn: true, ...(scopes ? { scopes } : {}) });
  await page.goto(path);
}

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test("tokens list access by preset, runner tokens as created at install, and revoke after confirming", async ({
  page,
}) => {
  await open(page, "/settings/tokens");
  const rows = page.getByRole("row");

  await expect(rows.filter({ hasText: "maria-soc-laptop" })).toContainText("Admin");
  await expect(rows.filter({ hasText: "prowler runner" })).toContainText("Created at install");
  await expect(rows.filter({ hasText: "old-laptop" })).toContainText("Revoked");
  await axe(page);

  const maria = rows.filter({ hasText: "lykoi_Qm4r" });
  await maria.getByRole("button", { name: "Revoke" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Revoke maria-soc?" });
  await expect(dialog).toContainText("stops working at once");
  await dialog.getByRole("button", { name: "Revoke token" }).click();
  await expect(page.getByText("Token revoked")).toBeVisible();
  await expect(maria).toContainText("Revoked");
});

test("a new token is shown once, then the list highlights it", async ({ page }) => {
  await open(page, "/settings/tokens/new");

  await page.getByLabel("Name").fill("ci-trivy-upload");
  await page.getByRole("radio", { name: /Custom/ }).check({ force: true });
  // React Aria keeps the real input visually hidden: click the visible label, as a person does.
  await page.getByText("sources:write", { exact: true }).click();
  await page.getByText("sources:read", { exact: true }).click();
  await axe(page);
  await page.getByRole("button", { name: "Create token" }).click();

  await expect(
    page.getByRole("heading", { name: "Token created for ci-trivy-upload" }),
  ).toBeVisible();
  await expect(
    page.getByText("lykoi_ShownOnceForTheTestToken0123456789abcdefgh").first(),
  ).toBeAttached();
  await expect(page.getByText("Custom: sources:write, sources:read")).toBeVisible();
  await page.getByRole("button", { name: "Done, back to tokens" }).click();
  await expect(page).toHaveURL(/created=/);
  await expect(page.getByText("lykoi_ShownOnceForTheTestToken")).toHaveCount(0);
});

test("the audit log names tokens, flags refusals and filters by outcome", async ({ page }) => {
  await open(page, "/settings/audit");
  const rows = page.getByRole("row");

  await expect(rows).toHaveCount(4);
  await expect(rows.nth(3)).toContainText("No valid token");
  await expect(rows.nth(2)).toContainText("Denied");
  await axe(page);

  await page.getByRole("button", { name: /Outcome/ }).click();
  await page.getByRole("menuitemcheckbox", { name: "Denied" }).click();
  await expect(page).toHaveURL(/outcome=denied/);
  await expect(rows).toHaveCount(3);
});

test("settings tabs show only what the token may open", async ({ page }) => {
  await open(page, "/settings/access", ["entities:read"]);
  const tabs = page.getByRole("navigation", { name: "Settings" }).getByRole("link");
  await expect(tabs).toHaveText(["Your access"]);

  await page.goto("/settings/tokens");
  await expect(page.getByText("It needs tokens:admin.")).toBeVisible();
});

test("matches the approved screenshots", async ({ page }) => {
  await open(page, "/settings/tokens");
  await expect(page.getByRole("table")).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveScreenshot("tokens.png");

  await page.goto("/settings/audit");
  await expect(page.getByRole("table")).toBeVisible();
  await expect(page).toHaveScreenshot("audit.png");
});
