// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.goto("/gallery");
  await expect(page.getByRole("heading", { name: "Components", level: 1 })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
});

test("has no accessibility violations", async ({ page }) => {
  const results = await new AxeBuilder({ page }).analyze();

  expect(results.violations).toEqual([]);
});

test("renders attacker text as text", async ({ page }) => {
  const dialogs: string[] = [];
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });

  await expect(page.getByText("<img src=x onerror=alert(1)>").first()).toBeVisible();
  expect(await page.locator("main img[src='x']").count()).toBe(0);
  expect(dialogs).toEqual([]);
});

test("works with the keyboard alone", async ({ page }) => {
  // The first focusable element shows the 2 px focus ring.
  await page.keyboard.press("Tab");
  const focused = page.locator(":focus-visible");
  await expect(focused).toHaveCount(1);
  await expect(focused).toHaveCSS("outline-width", "2px");

  // The confirmation dialog opens from the keyboard, traps focus and closes with Esc.
  const revoke = page.getByRole("button", { name: "Revoke token" });
  await revoke.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("alertdialog", { name: "Revoke maria-soc?" });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(dialog.locator(":focus")).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(revoke).toBeFocused();

  // A long value cut in the middle shows its full value on focus.
  const cut = page.locator("[aria-describedby]").filter({ hasText: "srv-batch-reporting" }).first();
  await cut.focus();
  await expect(
    page.getByRole("tooltip", { name: /nightly-reconciliation-worker-007/ }),
  ).toBeVisible();
});

test("matches its approved screenshot", async ({ page }) => {
  await expect(page).toHaveScreenshot("gallery.png", { fullPage: true });
});
