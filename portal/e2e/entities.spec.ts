// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { fakeApi } from "./fake-api";
import { HOST_ID, MERGED_ID, NOW } from "./fixtures";

async function open(page: Page, path: string) {
  await page.clock.setFixedTime(NOW);
  await fakeApi(page, { signedIn: true });
  await page.goto(path);
}

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test("the inventory lists entities with kind tabs, cut names and whole IPs", async ({ page }) => {
  await open(page, "/entities");
  const rows = page.getByRole("list", { name: "Entities" }).getByRole("link");

  await expect(rows).toHaveCount(5);
  await expect(page.getByRole("link", { name: /Hosts\s+47/ })).toBeVisible();
  const long = rows
    .nth(1)
    .getByTitle("srv-batch-reporting-nightly-reconciliation-worker-007-eu-west-1");
  await expect(long).toContainText("…");
  await expect(rows.nth(2)).toContainText("2001:db8:85a3::8a2e:370:7334");
  await expect(rows.nth(3)).toContainText("김민준");

  await page.getByRole("link", { name: /Users\s+4/ }).click();
  await expect(page).toHaveURL(/kind=user/);
  await expect(rows).toHaveCount(1);
  await axe(page);
});

test("an entity shows its identifiers, findings, a merge suggestion and its graph", async ({
  page,
}) => {
  await open(page, `/entities/${HOST_ID}`);

  await expect(page.getByRole("heading", { level: 1 })).toContainText("web-prod-03");
  await expect(page.getByText("wazuh-demo:003")).toBeVisible();
  await expect(page.getByText("254 open findings, the worst high.")).toBeVisible();
  await expect(page.getByText(/The worst 5 of 254/)).toBeVisible();

  const node = page.getByRole("button", {
    name: /^22\/tcp \(sshd\)\s?Medium\s?, service, exposes/,
  });
  await node.click();
  await expect(node).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText(/exposes \(from this entity\)/)).toBeVisible();
  await axe(page);

  // A full column: no node covers another's name or severity.
  await expect(page.getByText("more services")).toBeVisible();
  await expect(page.getByRole("button", { name: /^25\/tcp \(postfix\)/ })).toBeVisible();
  const boxes = await page
    .locator("[class*=graph] button")
    .evaluateAll((nodes) => nodes.map((n) => n.getBoundingClientRect().toJSON() as DOMRect));
  for (const [i, a] of boxes.entries()) {
    for (const b of boxes.slice(i + 1)) {
      const apart =
        a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
      expect(apart, `nodes at ${a.top} and ${b.top} overlap`).toBe(true);
    }
  }

  await page.getByRole("button", { name: "Not the same" }).click();
  await expect(page.getByRole("heading", { name: "Needs a decision" })).toBeHidden();
  await expect(page.getByText("Suggestion dismissed")).toBeVisible();
});

test("the graph has a list view and a full screen that Esc leaves", async ({ page }) => {
  await open(page, `/entities/${HOST_ID}`);

  await page.getByRole("radio", { name: "List" }).click();
  await expect(page.getByRole("table")).toContainText("443/tcp (nginx)");

  await page.getByRole("link", { name: "Full screen" }).click();
  await expect(page).toHaveURL(/view=graph/);
  await expect(page.getByRole("heading", { name: "Relationships of web-prod-03" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(new RegExp(`/entities/${HOST_ID}$`));
});

test("a merged ID explains the merge and offers to undo it", async ({ page }) => {
  await open(page, `/entities/${MERGED_ID}`);

  const banner = page.getByRole("status").filter({ hasText: "was merged into web-prod-03" });
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("Both held the strong identifier wazuh_agent");
  await expect(banner.getByRole("button", { name: "Undo merge" })).toBeVisible();
});

test("matches the approved screenshots", async ({ page }) => {
  await open(page, "/entities");
  await expect(page.getByRole("list", { name: "Entities" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveScreenshot("inventory.png");

  await page.goto(`/entities/${HOST_ID}`);
  await expect(page.getByRole("heading", { name: "Relationships" })).toBeVisible();
  await expect(page).toHaveScreenshot("entity.png", { fullPage: true });
});
