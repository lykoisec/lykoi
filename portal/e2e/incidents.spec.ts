// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { fakeApi } from "./fake-api";
import { HOSTILE, INCIDENT_ID, NOW, PATH_INCIDENT_ID } from "./fixtures";

async function open(page: Page, path: string) {
  await page.clock.setFixedTime(NOW);
  const dialogs: string[] = [];
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  await fakeApi(page, { signedIn: true, failingSources: 1 });
  await page.goto(path);
  return dialogs;
}

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test("the overview puts the incident first and reads posture on the risk scale", async ({
  page,
}) => {
  await open(page, "/");

  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  const deal = page.getByRole("region", { name: "Deal with these first" });
  await expect(
    deal.getByRole("link", { name: "Persistence after access on web-prod-03" }),
  ).toBeVisible();
  await expect(page.getByRole("region", { name: "Riskiest assets" })).toContainText("85");
  const domains = page.getByRole("region", { name: "Open findings by domain" });
  await expect(domains).toContainText("Risk 27");
  await expect(domains).toContainText("No source covers this yet");
  await expect(
    domains.getByRole("listitem").filter({ hasText: "Threat intelligence" }),
  ).toContainText("Nothing open");
  await expect(page.getByText("1 of 2")).toBeVisible();
  await axe(page);
});

test("the queue opens an incident in the panel and acknowledges it with undo", async ({ page }) => {
  await open(page, "/incidents");
  const rows = page.getByRole("list", { name: "Incidents" }).getByRole("link");
  await expect(rows).toHaveCount(1);

  await rows.first().click();
  const panel = page.getByRole("complementary", { name: "Incident" });
  await expect(panel).toContainText("accounts or SSH keys changed");
  await expect(panel).toContainText(HOSTILE);
  await axe(page);

  await panel.getByRole("button", { name: "Acknowledge incident" }).click();
  await expect(page.getByText("Incident acknowledged")).toBeVisible();
  await expect(panel).toContainText("Acknowledged");
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(panel.getByRole("button", { name: "Acknowledge incident" })).toBeVisible();
});

test("the incident page explains itself in time order, attacker text stays text", async ({
  page,
}) => {
  const dialogs = await open(page, `/incidents/${INCIDENT_ID}`);

  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Persistence after access on web-prod-03",
  );
  const why = page.getByRole("region", { name: "Why Lykoi grouped this" });
  // One group per condition, in the order its evidence began.
  await expect(why.getByRole("heading", { level: 3 })).toHaveText([
    "Vulnerable host",
    "Brute force",
    "Access",
    "Persistence",
  ]);
  // Six tries read as one line; the exploited vulnerability comes first.
  await expect(why.getByText("6 times: Guessing credentials from 203.0.113.45")).toBeVisible();
  await expect(why.getByText("8 findings, 1 exploited in the wild")).toBeVisible();
  const vulnerabilities = why.getByRole("link", { name: /^Open on the host/ });
  await expect(vulnerabilities).toHaveCount(5);
  await expect(vulnerabilities.first()).toContainText("CVE-2023-4911");
  await expect(why.getByRole("listitem").filter({ hasText: "CVE-2023-4911" }).last()).toContainText(
    "ExploitedEPSS 73%",
  );
  await why.getByRole("button", { name: "Show all 8" }).click();
  await expect(vulnerabilities).toHaveCount(8);
  await why.getByRole("button", { name: "Show all 6" }).click();
  await expect(
    why.getByRole("link", { name: "Guessing credentials from 203.0.113.45" }),
  ).toHaveCount(6);
  await expect(
    page.getByText("The same evidence also meets: Access after brute force."),
  ).toBeVisible();
  await expect(page.getByText("Isolate the host.")).toBeVisible();
  await expect(page.getByText(HOSTILE).first()).toBeVisible();
  expect(await page.locator("img[src='x']").count()).toBe(0);
  expect(dialogs).toEqual([]);
  await axe(page);

  await page.getByRole("button", { name: "Resolve incident" }).click();
  await expect(page.getByText("Resolved by a person.")).toBeVisible();
});

test("a path incident shows its path and why it resolved", async ({ page }) => {
  await open(page, `/incidents/${PATH_INCIDENT_ID}`);

  await expect(page.getByRole("heading", { name: "The path" })).toBeVisible();
  const steps = page.getByRole("list").filter({ hasText: "member of" }).getByRole("listitem");
  await expect(steps).toHaveText(["dev member of Admins", "Admins has policy AdministratorAccess"]);
  await expect(page.getByText("the path that made it no longer exists")).toBeVisible();
  await axe(page);
});

test("matches the approved screenshots", async ({ page }) => {
  await open(page, "/");
  await expect(page.getByRole("region", { name: "Sources" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveScreenshot("overview.png", { fullPage: true });

  await page.goto(`/incidents/${INCIDENT_ID}`);
  await expect(page.getByRole("heading", { name: "Why Lykoi grouped this" })).toBeVisible();
  await expect(page).toHaveScreenshot("incident.png", { fullPage: true });
});
