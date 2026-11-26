// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { fakeApi } from "./fake-api";
import { HOSTILE, NOW, OWN_SCAN_FINDING_ID } from "./fixtures";

async function open(page: Page, path: string) {
  await page.clock.setFixedTime(NOW);
  const dialogs: string[] = [];
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  await fakeApi(page, { signedIn: true });
  await page.goto(path);
  return dialogs;
}

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test("lists problems worst first, with counts and filters in the URL", async ({ page }) => {
  await open(page, "/findings");
  const problems = page.getByRole("list", { name: "Problems" }).getByRole("link");

  await expect(problems).toHaveCount(5);
  await expect(problems.first()).toContainText("CVE-2023-38408");
  // Threat intelligence says why it is first (ADR 0017).
  await expect(problems.first()).toContainText("Exploited");
  await expect(problems.first()).toContainText("EPSS 83%");
  await expect(page.getByText("5 problems in the last 7 days")).toBeVisible();
  await expect(page.getByRole("button", { name: /High\s+12/ })).toBeVisible();

  await page.getByRole("button", { name: /Critical\s+1/ }).click();
  await expect(page).toHaveURL(/severity=critical/);
  await expect(problems).toHaveCount(1);

  await page
    .getByRole("radio", { name: "30 days" })
    .or(page.getByRole("button", { name: "30 days" }))
    .click();
  await expect(page).toHaveURL(/period=30d/);
  await axe(page);
});

test("opens a problem in the panel, moves with J and K, and opens it with Enter", async ({
  page,
}) => {
  await open(page, "/findings");
  const problems = page.getByRole("list", { name: "Problems" }).getByRole("link");
  await expect(problems).toHaveCount(5);

  await problems.nth(3).click();
  const panel = page.getByRole("complementary", { name: "Problem" });
  await expect(
    panel.getByRole("heading", { name: "Ensure SSH root login is disabled." }),
  ).toBeVisible();
  await expect(panel).toContainText("Set PermitRootLogin no in sshd_config.");
  // The source's Markdown is shown as bold, code and a list; its HTML stays text.
  await expect(panel.locator("strong", { hasText: "PermitRootLogin no" })).toBeVisible();
  await expect(panel.locator("code", { hasText: "sshd_config" })).toBeVisible();
  await expect(panel.getByRole("listitem").filter({ hasText: "Restart sshd" })).toBeVisible();
  await expect(panel.getByText('<img src=x onerror="alert(1)">', { exact: false })).toBeVisible();
  await expect(panel.locator("img")).toHaveCount(0);
  await expect(panel).not.toContainText("**");
  await expect(panel.getByText(/reconciliation-worker-007/)).toBeVisible();

  await page.locator("body").press("j");
  await expect(panel.getByRole("heading", { level: 2 })).toContainText(
    "Host-based anomaly detection",
  );
  await page.keyboard.press("k");
  await page.keyboard.press("k");
  await expect(panel.getByRole("heading", { level: 2 })).toContainText("suspicious user agent");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/findings\/groups\/wazuh%3Arule%3A100200$/);
});

test("the problem page lists every source finding, with attacker text as text", async ({
  page,
}) => {
  const dialogs = await open(page, "/findings/groups/wazuh%3Arule%3A100200");

  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    `Web request with a suspicious user agent: ${HOSTILE}`,
  );
  await expect(page.getByRole("table").last().getByRole("link")).toHaveCount(1);
  expect(await page.locator("img[src='x']").count()).toBe(0);
  expect(dialogs).toEqual([]);
  await axe(page);
});

test("the finding page shows the raw line and the OCSF record as text", async ({ page }) => {
  const dialogs = await open(page, "/findings/groups/wazuh%3Arule%3A100200");
  await page.getByRole("link", { name: /suspicious user agent/ }).click();

  await expect(page.getByRole("heading", { name: "What the source reported" })).toBeVisible();
  await expect(page.getByText(`"${HOSTILE}"`, { exact: false }).first()).toBeVisible();
  await expect(page.getByLabel("Full OCSF record as JSON")).toContainText('"class_uid": 2004');
  await expect(page.getByRole("complementary", { name: "Context" })).toContainText("Actor, IP");
  expect(await page.locator("img[src='x']").count()).toBe(0);
  expect(dialogs).toEqual([]);
  await axe(page);
});

test("a finding from Lykoi's own scan says so, and why it opens no incident", async ({ page }) => {
  await open(page, `/findings/${OWN_SCAN_FINDING_ID}`);

  await expect(page.getByText("Suppressed.", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("Lykoi's own scan")).toBeVisible();
  await expect(page.getByText("it opens no incident and adds no risk")).toBeVisible();
  await axe(page);
});

test("matches the approved screenshots", async ({ page }) => {
  await open(page, "/findings?selected=wazuh%3Acheck%3Acis_ubuntu24-04%3A28500");
  await expect(page.getByRole("complementary", { name: "Problem" })).toContainText(
    "PermitRootLogin",
  );
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveScreenshot("findings.png");

  await page.goto("/findings/groups/wazuh%3Arule%3A100200");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page).toHaveScreenshot("problem.png", { fullPage: true });
});
