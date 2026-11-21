// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { fakeApi, type FakeOptions } from "./fake-api";
import { NOW } from "./fixtures";

const SOURCE = "00000000-0000-4000-8000-0000000000a1";

async function open(page: Page, path: string, options: FakeOptions = {}) {
  await page.clock.setFixedTime(NOW);
  await fakeApi(page, { signedIn: true, ...options });
  await page.goto(path);
}

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test("an empty install opens setup, and connecting tests and reports why it failed", async ({
  page,
}) => {
  await open(page, "/", { empty: true });
  await expect(page).toHaveURL(/\/setup$/);
  await expect(page.getByRole("heading", { name: "Set up your sources" })).toBeVisible();
  await expect(page.getByText(/On the way: Prowler/)).toBeVisible();

  await page.getByLabel("Wazuh API URL").fill("https://wazuh.example:55000");
  await page.getByLabel("Wazuh indexer URL").fill("https://wazuh.example:9200");
  await page.getByLabel("API user").fill("lykoi-reader");
  await page.getByLabel("Indexer user").fill("lykoi-reader");
  await page.getByLabel("API password").fill("wrong");
  await page.getByLabel("Indexer password").fill("indexer-secret");
  await page.getByRole("button", { name: "Connect Wazuh" }).click();

  await expect(page.getByRole("alert")).toContainText("Wazuh rejected the credentials");
  await expect(page.getByRole("alert")).toContainText("lykoi-reader");
  // Stored credentials are never shown again; only the changed one is typed.
  await expect(page.getByLabel("Indexer password")).toHaveValue("");
  await page.getByLabel("API password").fill("right");
  await page.getByRole("button", { name: "Connect Wazuh" }).click();

  await expect(page.getByRole("status").filter({ hasText: "Connected to Wazuh" })).toContainText(
    "The first collection has started.",
  );
  await expect(page.getByRole("link", { name: "See what Lykoi found" })).toBeVisible();
  await axe(page);
});

test("sources list errors first, with status in words and the runners", async ({ page }) => {
  await open(page, "/sources", { failingSources: 1 });
  const rows = page.getByRole("row");

  await expect(rows.nth(1)).toContainText("Wazuh EU 0");
  await expect(rows.nth(1)).toContainText("Error");
  await expect(rows.nth(1).getByRole("link", { name: "Fix" })).toBeVisible();
  await expect(rows.nth(2)).toContainText("Connected");
  await expect(rows.nth(2)).toContainText("10,385");
  await expect(page.getByText(/Never started\. Start it with/)).toBeVisible();
  await axe(page);
});

test("a source shows its runs and configuration, never its credentials", async ({ page }) => {
  await open(page, `/sources/${SOURCE}`);

  await expect(page.getByRole("heading", { name: "Wazuh (demo)", level: 1 })).toBeVisible();
  await expect(page.getByRole("table")).toContainText("10,385 new findings");
  await expect(page.getByText("Stored, never shown")).toBeVisible();
  await expect(page.getByText("https://wazuh.demo.invalid:55000/")).toBeVisible();
  await page.getByRole("button", { name: "Collect now" }).click();
  await expect(page.getByText("Collection queued")).toBeVisible();
  await axe(page);
});

test("settings delete a source only after a confirmation", async ({ page }) => {
  await open(page, `/sources/${SOURCE}/settings`);
  await expect(page.getByLabel("API user")).toHaveValue("lykoi-reader");
  await expect(page.getByLabel("API password")).toHaveValue("");
  await axe(page);

  await page.getByRole("button", { name: "Delete source" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Delete Wazuh (demo)?" });
  await expect(dialog).toContainText("cannot be undone");
  await dialog.getByRole("button", { name: "Keep source" }).click();
  await expect(dialog).toBeHidden();

  await page.getByRole("button", { name: "Delete source" }).click();
  await dialog.getByRole("button", { name: "Delete source" }).click();
  await expect(page).toHaveURL(/\/sources$/);
  await expect(page.getByText("Connect your first source")).toBeVisible();
});

test("matches the approved screenshots", async ({ page }) => {
  await open(page, "/sources", { failingSources: 1 });
  await expect(page.getByRole("heading", { name: "Runners" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveScreenshot("sources.png");

  await page.goto("/setup");
  await expect(page.getByLabel("Wazuh API URL")).toBeVisible();
  await expect(page).toHaveScreenshot("setup.png", { fullPage: true });
});
