// Slice 42: the two settings pages that no other journey opens. An Owner makes an admin key, sees it once, and revokes
// it; the billing page says which plan the Organization is on. The Organization has the longest name there can be, in one
// word: no page may scroll sideways for it on a phone (support/accessibility.ts looks).
import { LIMITS } from "@antireverse/protocol";
import { signIn, stepUp } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

const LONGEST_NAME = "Unbroken".repeat(LIMITS.nameMax / 8);

test("an Owner makes and revokes an admin key, and reads the plan", async ({ page }) => {
  const owner = await signIn(page);
  await page.getByLabel("Organization name").fill(LONGEST_NAME);
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  await expect(page).toHaveURL(/\/apps$/);
  await stepUp(page, owner, "/settings/keys");

  const rows = page.getByTestId("key-row");
  await page.getByLabel("Name", { exact: true }).fill("Build server");
  await page.getByTestId("make-key-form").getByRole("button").click();
  await expect(page.getByTestId("made-admin-key")).toHaveText(/^aro_[A-Za-z0-9_-]{43}$/);
  await expect(rows.filter({ hasText: "Build server" })).toHaveAttribute("data-status", "active");

  await page.reload();
  await expect(page.getByTestId("made-admin-key")).toHaveCount(0);
  await page.getByRole("button", { name: /Build server/ }).click();
  await expect(page.getByTestId("keys-notice")).toHaveText("Key revoked. It no longer works.");
  await expect(rows.filter({ hasText: "Build server" })).toHaveAttribute("data-status", "revoked");

  await page.getByTestId("nav-billing").click();
  await expect(page.getByRole("heading", { level: 1, name: "Billing" })).toBeVisible();

  await page.goto("/nothing-here");
  await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible();
  // The tab says so too, also where the page that was asked for has a title of its own.
  await page.goto("/incidents/inc_000000000000000000000000");
  await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible();
  await expect(page).toHaveTitle("Page not found · Airverse Console");
  // And after a link, when the title of the page that was asked for arrives last.
  await page.goto("/apps");
  await page.getByTestId("nav-billing").click();
  await expect(page.getByRole("heading", { level: 1, name: "Billing" })).toBeVisible();
  await page.evaluate(() => {
    const { next } = window as unknown as { next: { router: { push: (path: string) => void } } };
    next.router.push("/incidents/inc_000000000000000000000001");
  });
  await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible();
  await page.waitForTimeout(500);
  await expect(page).toHaveTitle("Page not found · Airverse Console");
  await page.goto("/settings/billing");
  await page.getByTestId("switch-organization").click();
  await page.getByRole("button", { name: `Open ${LONGEST_NAME}` }).click();
  await expect(page).toHaveURL(/\/apps$/);
});
