// Slice 18i, step F in a real browser: App safe mode from the Policy page. An enforced Rule; the switch's confirmation
// names the App and the Environment and states what will only observe; with the Environment typed and a reason, safe
// mode holds: the banner says what is suspended, who threw it and why, the top bar shows the state, and the enforced
// Rule keeps its stored mode, marked "served as Monitor". Lifted with a reason, everything is back as stored.
import type { Page } from "@playwright/test";
import { signIn, stepUpHere } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

/** The signed-in address: sensitive acts ask for a step-up by a code mailed to it (slice 24b2). */
let address = "";

async function createOrganizationAndApp(page: Page): Promise<void> {
  address = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByTestId("organization-created")).toBeVisible();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByRole("link", { name: "New App" }).first().click();
  await page.getByLabel("App name").fill("shop-web");
  await page.getByRole("button", { name: "Create App" }).click();
  await expect(page.getByTestId("app-created")).toHaveText("shop-web is ready");
}

async function enforceAdminRule(page: Page): Promise<void> {
  await page.getByTestId("policy-link").click();
  await expect(page).toHaveURL(/\/policy/);
  await stepUpHere(page, address);
  await expect(page).toHaveURL(/\/policy\?environment=development$/);
  await page.getByLabel("Rule name").fill("Admin area");
  await page.getByLabel("Path pattern").fill("/api/admin/**");
  await page.getByRole("button", { name: "Add Rule" }).click();
  const row = page.getByTestId("rule-row").filter({ hasText: "/api/admin/**" });
  await expect(row).toHaveAttribute("data-mode", "monitor");
  await row.getByTestId("rule-promote").click();
  const dialog = page.getByTestId("policy-confirm");
  await dialog.getByTestId("confirm-reason").fill("Admin area must not be reachable");
  await dialog.getByTestId("confirm-submit").click();
  await expect(row).toHaveAttribute("data-mode", "enforce");
}

test("App safe mode is thrown from the Policy page with a reason, shown everywhere, and lifted again", async ({
  page,
}) => {
  test.setTimeout(120_000);
  await createOrganizationAndApp(page);
  await enforceAdminRule(page);
  const row = page.getByTestId("rule-row").filter({ hasText: "/api/admin/**" });
  await expect(page.getByTestId("switches-banner")).toHaveCount(0);
  await expect(row.getByTestId("rule-served-monitor")).toHaveCount(0);

  // Throw: the confirmation names the App and the Environment and what will only observe.
  const confirm = page.getByTestId("safe-mode-confirm");
  await confirm.getByText("Turn on safe mode…").click();
  await expect(confirm).toContainText("Turn on safe mode for shop-web in development?");
  await expect(confirm).toContainText("1 enforced Rule and 0 enforced virtual patches will only observe");
  await confirm.getByLabel("Type development to confirm").fill("development");
  await confirm.getByLabel("Reason").fill("Admin rule blocks the support team");
  await confirm.getByRole("button", { name: "Turn on safe mode" }).click();

  // Held: the banner, the top-bar state, the Rule served as Monitor with its stored mode kept.
  const banner = page.getByTestId("switches-banner");
  await expect(banner).toContainText("Safe mode in development");
  await expect(banner).toContainText("Admin rule blocks the support team");
  await expect(banner).toContainText("Containment blocks still block");
  await expect(page.getByTestId("switches-state")).toContainText("Safe mode");
  await expect(row).toHaveAttribute("data-mode", "enforce");
  await expect(row.getByTestId("rule-served-monitor")).toBeVisible();
  // The banner is on every page of the App.
  await page.getByRole("link", { name: "Builds" }).click();
  await expect(page).toHaveURL(/\/builds/);
  await expect(page.getByTestId("switches-banner")).toContainText("Safe mode in development");
  await banner.getByRole("link", { name: "Open Policy" }).click();

  // Lift with a reason: everything as stored.
  const lift = page.getByTestId("safe-mode-lift");
  await lift.getByLabel("Reason").fill("Support team allowlisted");
  await lift.getByRole("button", { name: "Lift safe mode" }).click();
  await expect(page.getByTestId("switches-banner")).toHaveCount(0);
  await expect(page.getByTestId("switches-state")).toHaveCount(0);
  await expect(row.getByTestId("rule-served-monitor")).toHaveCount(0);
  await expect(row).toHaveAttribute("data-mode", "enforce");
});
