// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { fakeApi, RUNNER, TOKEN } from "./fake-api";

async function axe(page: import("@playwright/test").Page) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations).toEqual([]);
}

test.describe("sign in", () => {
  test("a signed-out visit goes to sign-in and comes back after it", async ({ page }) => {
    await fakeApi(page);
    await page.goto("/incidents?status=open");

    await expect(page).toHaveURL(/\/sign-in\?next=%2Fincidents%3Fstatus%3Dopen$/);
    await page.getByLabel("API token").fill(TOKEN);
    await page.getByRole("button", { name: "Sign in" }).click();

    await expect(page).toHaveURL(/\/incidents\?status=open$/);
    await expect(page.getByRole("heading", { name: "Incidents", level: 1 })).toBeVisible();
  });

  test("says why a token was refused", async ({ page }) => {
    await fakeApi(page);
    await page.goto("/sign-in");
    const field = page.getByLabel("API token");

    await field.fill("lykoi_wrong");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert")).toContainText("That token isn't valid");

    await field.fill(RUNNER);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert")).toContainText("Runner tokens can't sign in");
    await axe(page);
  });

  test("a token that can read nothing is turned away", async ({ page }) => {
    await fakeApi(page, { scopes: ["incidents:write"] });
    await page.goto("/sign-in");

    await page.getByLabel("API token").fill(TOKEN);
    await page.getByRole("button", { name: "Sign in" }).click();

    await expect(page.getByRole("alert")).toContainText("This token can't read anything here");
    await expect(page).toHaveURL(/\/sign-in$/);
  });

  test("never follows a next link off the portal", async ({ page }) => {
    await fakeApi(page);
    await page.goto("/sign-in?next=//evil.example/x");

    await page.getByLabel("API token").fill(TOKEN);
    await page.getByRole("button", { name: "Sign in" }).click();

    await expect(page).toHaveURL("http://127.0.0.1:5173/");
  });

  test("matches its approved screenshot", async ({ page }) => {
    await fakeApi(page);
    await page.goto("/sign-in");
    await page.evaluate(() => document.fonts.ready);
    await expect(page).toHaveScreenshot("sign-in.png", { fullPage: true });
  });
});

test.describe("shell", () => {
  test("shows only what the token can read, and source health", async ({ page }) => {
    await fakeApi(page, {
      signedIn: true,
      scopes: ["entities:read", "sources:read"],
      failingSources: 1,
    });
    await page.goto("/entities");

    const rail = page.getByRole("navigation", { name: "Main" });
    await expect(rail.getByRole("link")).toHaveText(["", "", "", ""]);
    await expect(rail.getByRole("link", { name: "Incidents" })).toHaveCount(0);
    await expect(rail.getByRole("link", { name: "Inventory" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    await expect(page.getByRole("link", { name: "1 source in error" })).toBeVisible();
    await axe(page);
  });

  test("a failing source that was turned off raises no alarm", async ({ page }) => {
    await fakeApi(page, { signedIn: true, disabledFailingSource: true });
    await page.goto("/");

    await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
    await expect(page.getByRole("link", { name: /in error/ })).toHaveCount(0);
    await expect(page.getByText("Old Wazuh: in error")).toHaveCount(0);
  });

  test("works with the keyboard: search, side menu, token menu", async ({ page }) => {
    await fakeApi(page, { signedIn: true });
    await page.goto("/incidents");
    await expect(page.getByRole("heading", { name: "Incidents", level: 1 })).toBeVisible();

    await page.keyboard.press("/");
    await expect(page.getByRole("searchbox")).toBeFocused();
    await page.keyboard.type("web-prod-03");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/entities\?q=web-prod-03$/);

    const toggle = page.getByRole("button", { name: "Menu", exact: true });
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    const menu = page.getByRole("navigation", { name: "Menu" });
    await expect(menu.getByRole("link", { name: "Overview" })).toBeFocused();
    await expect(page.getByText("lykoi 0.1.0")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(toggle).toBeFocused();

    await page.getByRole("button", { name: "MS, token menu for maria-soc" }).click();
    await expect(page.getByRole("menu")).toContainText("maria-soc");
    await page.getByRole("menuitem", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
  });

  test("the side menu closes from its toggle, outside clicks and its links", async ({ page }) => {
    await fakeApi(page, { signedIn: true });
    await page.goto("/incidents");
    const toggle = page.getByRole("button", { name: "Menu", exact: true });
    const menu = page.getByRole("navigation", { name: "Menu" });

    await toggle.click();
    await expect(menu).toBeVisible();
    await toggle.click();
    await expect(menu).toBeHidden();

    await toggle.click();
    await page.mouse.click(1200, 600);
    await expect(menu).toBeHidden();

    await toggle.click();
    await menu.getByRole("link", { name: "Inventory" }).click();
    await expect(page).toHaveURL(/\/entities$/);
    await expect(menu).toBeHidden();
  });

  test("no shortcut fires while typing", async ({ page }) => {
    await fakeApi(page, { signedIn: true });
    await page.goto("/sign-in");
    await page.getByLabel("API token").fill("abc/");
    await expect(page.getByLabel("API token")).toHaveValue("abc/");
  });

  test("an unknown path shows the not-found page", async ({ page }) => {
    await fakeApi(page, { signedIn: true });
    await page.goto("/nowhere");
    await expect(
      page.getByRole("heading", { name: "Nothing lives at this address" }),
    ).toBeVisible();
    await axe(page);
  });

  test("your access lists the token and the version", async ({ page }) => {
    await fakeApi(page, { signedIn: true });
    await page.goto("/settings/access");
    await expect(page.getByText("maria-soc")).toBeVisible();
    await expect(page.getByText("0.1.0")).toBeVisible();
    await expect(page.getByText("tokens:admin")).toBeVisible();
    await axe(page);
  });

  test("matches its approved screenshot with the menu open", async ({ page }) => {
    await fakeApi(page, { signedIn: true, failingSources: 1 });
    await page.goto("/incidents");
    await expect(page.getByRole("heading", { name: "Incidents", level: 1 })).toBeVisible();
    await page.getByRole("button", { name: "Menu", exact: true }).click();
    await page.evaluate(() => document.fonts.ready);
    await expect(page).toHaveScreenshot("shell-menu-open.png");
  });
});
