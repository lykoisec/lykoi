// SPDX-License-Identifier: AGPL-3.0-or-later
import { truncateSync, writeFileSync } from "node:fs";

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
  const collections: string[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/runs")) collections.push(r.url());
  });
  await expect(page).toHaveURL(/\/setup$/);
  await expect(page.getByRole("heading", { name: "Set up your sources" })).toBeVisible();
  await expect(page.getByText(/On the way: MISP and OpenCTI/)).toBeVisible();

  await page.getByLabel("Wazuh API URL").fill("https://wazuh.example:55000");
  // No ligatures: JetBrains Mono would draw "://" as a space and a slash.
  expect(
    await page
      .getByLabel("Wazuh API URL")
      .evaluate((e) => getComputedStyle(e).fontVariantLigatures),
  ).toBe("none");
  await page.getByLabel("Wazuh indexer URL").fill("https://wazuh.example:9200");
  await page.getByLabel("API user").fill("lykoi-reader");
  await page.getByLabel("Indexer user").fill("lykoi-reader");
  await page.getByLabel("API password").fill("wrong");
  await page.getByLabel("Indexer password").fill("indexer-secret");
  // "More settings" opens inside the source; it used to close the whole row.
  await page.getByRole("button", { name: "More settings" }).click();
  await expect(page.getByLabel("CA certificate (PEM)")).toBeVisible();
  await expect(page.getByLabel("Wazuh API URL")).toHaveValue("https://wazuh.example:55000");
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
  // Connected: the button now saves changes, and saving starts no second collection.
  await expect(page.getByRole("button", { name: "Connect Wazuh" })).toHaveCount(0);
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("button", { name: "Save changes" })).toBeEnabled();
  expect(collections).toHaveLength(1);
  await axe(page);
});

test("setup shows a tool already set up, and adds another only when asked", async ({ page }) => {
  await open(page, "/setup");
  // The first tool still to set up opens; Wazuh, already set up, waits to be asked.
  await expect(page.getByRole("button", { name: /^Wazuh/ })).toHaveAttribute(
    "aria-expanded",
    "false",
  );
  await page.getByRole("button", { name: /^Wazuh/ }).click();

  await expect(page.getByRole("link", { name: "Wazuh (demo)" })).toBeVisible();
  await expect(page.getByLabel("Wazuh API URL")).toHaveCount(0);
  await page.getByRole("button", { name: "Add another Wazuh" }).click();
  await expect(page.getByLabel("Wazuh API URL")).toBeVisible();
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
  await expect(page.getByText(/Never started\. Start it with/)).toHaveCount(2);
  await axe(page);
});

test("a source in the middle of a scan says how far it got", async ({ page }) => {
  await open(page, "/sources", { scanningSource: true });
  const row = page.getByRole("row").filter({ hasText: "AWS production" });

  await expect(row).toContainText("Running");
  await expect(row).toContainText("1 of 2 done, about 4 min left");
  await axe(page);
});

test("a source shows its runs and configuration, never its credentials", async ({ page }) => {
  await open(page, `/sources/${SOURCE}`);

  await expect(page.getByRole("heading", { name: "Wazuh (demo)", level: 1 })).toBeVisible();
  await expect(page.getByRole("table")).toContainText("10,385 new findings");
  await expect(page.getByText("Stored, never shown")).toBeVisible();
  await expect(page.getByText("https://wazuh.demo.invalid:55000/")).toBeVisible();
  // A certificate is counted, not printed as pages of base64.
  await expect(page.getByText("1 certificate (PEM)")).toBeVisible();
  await expect(page.getByText("BEGIN CERTIFICATE")).toHaveCount(0);
  await expect(page.getByText(/^Alerts every 30 s, last read/)).toBeVisible();
  await page.getByRole("button", { name: "Collect now" }).click();
  await expect(page.getByText("Collection queued")).toBeVisible();
  await axe(page);
});

test("the commands to add a machine show only when asked, per platform", async ({ page }) => {
  await open(page, `/sources/${SOURCE}`);
  const section = page.getByRole("region", { name: "Add machines" });
  await expect(section).toContainText("The commands include the enrolment password");
  await expect(section.getByRole("code")).toHaveCount(0);

  await section.getByRole("button", { name: "Show the commands" }).click();
  await expect(section.getByText(/apt-get install -y wazuh-agent=4\.14\.11-1/)).toBeVisible();
  await expect(section).toContainText("TCP 1514 and 1515");
  await axe(page);
  await section.getByRole("radio", { name: "Windows (PowerShell as administrator)" }).click();
  await expect(section.getByText(/msiexec/)).toBeVisible();
  await expect(section).toContainText("PowerShell run as administrator");

  await section.getByRole("button", { name: "Hide the commands" }).click();
  await expect(section.getByText(/msiexec/)).toBeHidden();
  await expect(section.getByRole("button", { name: "Show the commands" })).toBeVisible();
});

test("a mistyped source address says nothing is there, not that the API is down", async ({
  page,
}) => {
  await open(page, "/sources/setup");
  await expect(page.getByRole("heading", { name: "Nothing lives at this address" })).toBeVisible();
  await expect(page.getByText(/Check that the Lykoi API is running/)).toHaveCount(0);
  await axe(page);
});

test("a source runs at a time of day on chosen days, in its time zone", async ({ page }) => {
  await open(page, `/sources/${SOURCE}/settings`);
  const how = page.getByRole("radiogroup", { name: "Collect how often" });
  await expect(page.getByLabel("Every", { exact: true })).toHaveValue("15");
  await expect(page.getByText("Every 15 minutes. Counted from the last run")).toBeVisible();

  await page.getByLabel("Every", { exact: true }).fill("2");
  await expect(page.getByText("Between 5 minutes and a week.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save schedule" })).toBeDisabled();

  await how.getByRole("radio", { name: "On some days at" }).click();
  const days = page.getByRole("group", { name: "Days" });
  for (const day of ["Tue", "Wed", "Thu", "Sat", "Sun"]) {
    await days.getByText(day, { exact: true }).click();
    await expect(days.getByRole("checkbox", { name: day })).not.toBeChecked();
  }
  await page.getByLabel("Time zone").fill("Europe/Madrid");
  await expect(
    page.getByText("Mon, Fri at 03:00 Europe/Madrid. A run started by hand does not move it."),
  ).toBeVisible();
  await axe(page);
  await page.getByRole("button", { name: "Save schedule" }).click();
  await expect(page.getByText("Collection settings saved")).toBeVisible();

  await page.getByRole("link", { name: "Back to Wazuh (demo)" }).click();
  await expect(page.getByText("Mon, Fri at 03:00 Europe/Madrid")).toBeVisible();
});

test("a demo source says so and offers nothing that would read a tool", async ({ page }) => {
  await open(page, "/sources/00000000-0000-4000-8000-00000000d0e1", { demoSource: true });

  await expect(page.getByText("Demo data", { exact: true })).toBeVisible();
  await expect(page.getByText("Demo data, not collected")).toBeVisible();
  await expect(page.getByRole("button", { name: "Collect now" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Add machines" })).toHaveCount(0);
  await expect(page.getByText(/^Alerts every/)).toHaveCount(0);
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
  await page.getByRole("button", { name: /^Wazuh/ }).click();
  await page.getByRole("button", { name: "Add another Wazuh" }).click();
  await expect(page.getByLabel("Wazuh API URL")).toBeVisible();
  await expect(page).toHaveScreenshot("setup.png", { fullPage: true });
});

test("an Import tool is set up by uploading its first results file", async ({ page }) => {
  await open(page, "/setup", { empty: true });
  await page.getByRole("button", { name: /Trivy/ }).first().click();
  await page
    .getByRole("group", { name: /^Trivy/ })
    .getByText("Yes, I'll upload its reports")
    .click();
  await expect(
    page.getByText("trivy image --format json --output report.json IMAGE"),
  ).toBeVisible();
  await expect(page.getByText("Drop the file here, up to 100 MiB. Gzip is fine.")).toBeVisible();
  await axe(page);

  const chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: "Choose file" }).click();
  await (
    await chooser
  ).setFiles({
    name: "report.json",
    mimeType: "application/json",
    buffer: Buffer.from("{}"),
  });

  const files = page.getByRole("list", { name: "Uploaded files" });
  await expect(files).toContainText("report.json");
  await expect(files).toContainText("1.1 MiB");
  await expect(files).toContainText("Imported, 241 records");
});

test("a file that is not a report says why, and one too large never leaves the page", async ({
  page,
}, testInfo) => {
  await open(page, "/setup", { empty: true });
  await page.getByRole("button", { name: /Trivy/ }).first().click();
  await page
    .getByRole("group", { name: /^Trivy/ })
    .getByText("Yes, I'll upload its reports")
    .click();

  let chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: "Choose file" }).click();
  await (
    await chooser
  ).setFiles({ name: "bad.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await expect(page.getByRole("list", { name: "Uploaded files" })).toContainText(
    "This is not a Trivy JSON report",
  );

  chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: "Choose file" }).click();
  const huge = testInfo.outputPath("huge.json");
  writeFileSync(huge, "");
  truncateSync(huge, 100 * 1024 * 1024 + 1); // sparse: nothing is really written
  await (await chooser).setFiles(huge);
  await expect(page.getByText("The file was not uploaded")).toBeVisible();
  await expect(page.getByText(/LYKOI_IMPORT_MAX_BYTES/)).toBeVisible();
});

test("a tool nobody runs yet is set up for Lykoi's runner and scanned", async ({ page }) => {
  await open(page, "/setup", { empty: true });
  await page.getByRole("button", { name: /Trivy/ }).first().click();

  await expect(page.getByText("The Trivy runner isn't running")).toBeVisible();
  await expect(page.getByText("docker compose --profile runners up -d runner-trivy")).toBeVisible();
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByText("Trivy runner connected")).toBeVisible();
  await axe(page);

  await page.getByLabel("Images to scan").fill("nginx:1.27, ghcr.io/acme/web:1.4");
  await page.getByRole("button", { name: "Set up Trivy" }).click();
  await page.getByRole("button", { name: "Run first scan now" }).click();
  await expect(page.getByText("First scan queued.")).toBeVisible();
});

test("a runner without credentials says so before any scan fails", async ({ page }) => {
  await open(page, "/setup", {
    empty: true,
    prowlerRunner: "connected",
    prowlerNoCredentials: true,
  });
  await page
    .getByRole("button", { name: /Prowler/ })
    .first()
    .click();
  await expect(page.getByText("The Prowler runner can't scan yet")).toBeVisible();
  await expect(page.getByText(/The Prowler runner has no AWS credentials/)).toBeVisible();
  await expect(page.getByText("Prowler runner connected")).toHaveCount(0);
  await axe(page);

  await page.goto("/sources");
  const prowler = page.getByRole("listitem").filter({ hasText: "Prowler" });
  await expect(prowler).toContainText("Can't scan");
  await expect(prowler).toContainText("no AWS credentials");
});

test("a source nothing has scanned for weeks says its findings are about to go", async ({
  page,
}) => {
  await open(page, "/sources/00000000-0000-4000-8000-00000000057a", { staleSource: true });
  await expect(page.getByText("Findings from this source will be removed soon")).toBeVisible();
  await expect(page.getByText(/Run a new scan to keep them up to date/)).toBeVisible();
  await axe(page);

  // A source that collects every 15 minutes is nowhere near it.
  await page.goto("/sources/00000000-0000-4000-8000-0000000000a1");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByText(/will be removed soon|are being removed/)).toHaveCount(0);
});

test("a managed source with optional settings can be set up with none of them", async ({
  page,
}) => {
  await open(page, "/setup", { empty: true, prowlerRunner: "connected" });
  await page
    .getByRole("button", { name: /Prowler/ })
    .first()
    .click();

  await expect(page.getByText("Prowler runner connected")).toBeVisible();
  // Every setting is in view, and none is required: empty regions scan them all.
  for (const label of ["Regions", "Role to assume", "External ID"]) {
    await expect(page.getByLabel(label)).toBeVisible();
    await expect(page.getByLabel(label)).not.toHaveAttribute("aria-required", "true");
  }
  await expect(page.getByText("More settings")).toBeHidden();
  await axe(page);

  await page.getByRole("button", { name: "Set up Prowler" }).click();
  await page.getByRole("button", { name: "Run first scan now" }).click();
  await expect(page.getByText("First scan queued.")).toBeVisible();
});

test("the setup row open at first can be closed", async ({ page }) => {
  await open(page, "/setup", { empty: true });
  const first = page.getByRole("button", { name: /Wazuh/ }).first();
  await expect(first).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByLabel("Wazuh API URL")).toBeVisible();

  await first.click();
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByLabel("Wazuh API URL")).toBeHidden();
});
