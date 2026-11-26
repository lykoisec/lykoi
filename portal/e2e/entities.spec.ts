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
  const wazuh = page.getByRole("link", { name: "See in Wazuh (opens in a new tab)" });
  await expect(wazuh).toHaveAttribute("href", /endpoints-summary#\/agents\?tab=welcome&agent=003$/);
  await expect(wazuh).toHaveAttribute("target", "_blank");
  await expect(wazuh).toHaveAttribute("rel", "noopener noreferrer");
  await expect(page.getByText("254 open findings, the worst high.")).toBeVisible();
  await expect(page.getByText(/The worst 5 of 254/)).toBeVisible();

  const node = page.getByRole("button", { name: /^22\/tcp \(sshd\)\s?Medium\s?, service/ });
  await node.click();
  await expect(node).toHaveAttribute("aria-pressed", "true");
  const panel = page.getByRole("complementary", { name: "Selected entity" });
  await expect(panel).toContainText("web-prod-03 exposes it");
  const details = panel.getByRole("link", { name: "Open details in a new tab" });
  await expect(details).toHaveAttribute("target", "_blank");
  await expect(details).toHaveAttribute("href", "/entities/00000000-0000-4000-8000-0000000000c3");
  await axe(page);

  // Every service is drawn, the critical one too, and no node covers another.
  await expect(page.getByRole("button", { name: /^25\/tcp \(postfix\)\s?Critical/ })).toBeVisible();
  const boxes = await page
    .locator(".react-flow__node")
    .evaluateAll((nodes) => nodes.map((n) => n.getBoundingClientRect().toJSON() as DOMRect));
  expect(boxes).toHaveLength(10);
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

test("the graph grows by expanding a node or by hops, and moves and zooms", async ({ page }) => {
  await open(page, `/entities/${HOST_ID}`);
  const peer = page.getByRole("button", { name: /^203\.0\.113\.7\s?High\s?, IP,/ });
  await expect(page.getByRole("button", { name: /^22\/tcp \(sshd\)/ })).toBeVisible();
  await expect(peer).toBeHidden();

  // The keyboard selects as a click does.
  await page.getByRole("button", { name: /^22\/tcp \(sshd\)/ }).focus();
  await page.keyboard.press("Enter");
  const panel = page.getByRole("complementary", { name: "Selected entity" });
  await panel.getByRole("button", { name: "Show its relationships" }).click();
  await expect(peer).toBeVisible();
  await expect(panel.getByRole("button", { name: "All 2 relationships shown" })).toBeDisabled();
  await expect(panel).toContainText("11 entities, 10 relationships");

  // Two hops from the start reach the same address.
  await page.getByRole("radio", { name: "1 hop" }).click();
  await page.getByRole("radio", { name: "2 hops" }).click();
  await expect(page).toHaveURL(/hops=2/);
  await expect(peer).toBeVisible();
  await expect(peer).toHaveAccessibleName(/2 hops away/);

  // Drag moves the picture; the buttons zoom it.
  const viewport = page.locator(".react-flow__viewport");
  await expect(page.locator(".react-flow__pane")).toBeVisible();
  const before = await viewport.getAttribute("style");
  const pane = await page.locator(".react-flow__pane").boundingBox();
  if (!pane) throw new Error("no pane");
  await page.mouse.move(pane.x + 20, pane.y + 20);
  await page.mouse.down();
  await page.mouse.move(pane.x + 140, pane.y + 90, { steps: 5 });
  await page.mouse.up();
  await expect(viewport).not.toHaveAttribute("style", before ?? "");
  const moved = await viewport.getAttribute("style");
  await page.getByRole("button", { name: "Zoom In" }).click();
  await expect(viewport).not.toHaveAttribute("style", moved ?? "");
  await axe(page);
});

test("selecting one node after another moves the side panel", async ({ page }) => {
  await open(page, `/entities/${HOST_ID}`);
  const panel = page.getByRole("complementary", { name: "Selected entity" });
  const sshd = page.getByRole("button", { name: /^22\/tcp \(sshd\)/ });
  const postfix = page.getByRole("button", { name: /^25\/tcp \(postfix\)/ });

  await sshd.click();
  await expect(panel.getByRole("heading")).toHaveText("22/tcp (sshd)");
  await postfix.click();
  await expect(panel.getByRole("heading")).toHaveText("25/tcp (postfix)");
  await expect(postfix).toHaveAttribute("aria-pressed", "true");
  await expect(sshd).toHaveAttribute("aria-pressed", "false");
  await page.getByRole("button", { name: /^web-prod-03/ }).click();
  await expect(panel.getByRole("heading")).toHaveText("web-prod-03");
  await expect(page.getByText("Unexpected Application Error")).toBeHidden();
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
