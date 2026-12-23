// Slice 46 in a real browser: a sensitive change that needs "Confirm it is you" first is there again afterwards, filled
// in and not sent. Two forms unlike each other: one whose action answers with a redirect (an invitation), and one folded
// away that asks for the Environment by name (safe mode). A Rule's promotion is in getting-started.e2e.ts.
import type { Page } from "@playwright/test";
import { codeAfter, codeMailedTo, newAddress, signIn } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

/** Confirms by the mailed code on the page where the refused change has led. */
async function confirm(page: Page, address: string): Promise<void> {
  await expect(page.getByRole("heading", { name: "Confirm it is you" })).toBeVisible();
  const earlier = codeMailedTo(address);
  await page.getByRole("button", { name: "Email me a code" }).click();
  await page.getByLabel("Code of six digits").fill(await codeAfter(address, earlier));
  await page.getByRole("button", { name: "Confirm" }).click();
}

test("what was filled in before the confirmation is there after it, and is sent by the person", async ({
  page,
  browser,
}) => {
  test.setTimeout(120_000);
  const address = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByRole("link", { name: "New App" }).first().click();
  await page.getByLabel("App name").fill("shop-web");
  await page.getByRole("button", { name: "Create App" }).click();
  await expect(page.getByTestId("app-created")).toHaveText("shop-web is ready");

  const policy = page.getByTestId("policy-link");
  await policy.click();
  const safeMode = page.getByTestId("safe-mode-confirm");
  await safeMode.getByText("Turn on safe mode…").click();
  await safeMode.getByLabel("Type development to confirm").fill("development");
  await safeMode.getByLabel("Reason").fill("Support cannot work");
  await safeMode.getByRole("button", { name: "Turn on safe mode" }).click();
  await confirm(page, address);
  const back = page.getByTestId("kept-change");
  await expect(back).toHaveText(/Nothing has been changed yet.*press “Turn on safe mode” again/);
  await expect(back).toBeFocused();
  await expect(page.getByTestId("switches-banner")).toHaveCount(0);
  await expect(safeMode.getByLabel("Reason")).toHaveValue("Support cannot work");
  await safeMode.getByRole("button", { name: "Turn on safe mode" }).click();
  await expect(page.getByTestId("switches-banner")).toContainText("Support cannot work");
  await expect(back).toHaveCount(0);

  // Another session of the same person: nobody has confirmed anything in it yet.
  const other = await browser.newContext();
  const members = await other.newPage();
  const invited = newAddress("viewer");
  await members.goto("/sign-in");
  const earlier = codeMailedTo(address);
  await members.getByLabel("Email address").fill(address);
  await members.getByRole("button", { name: "Send code" }).click();
  await members.getByLabel("Code", { exact: true }).fill(await codeAfter(address, earlier));
  await members.getByRole("button", { name: "Sign in", exact: true }).click();
  await members.getByRole("link", { name: "Members" }).click();
  await members.getByLabel("Email address").fill(invited);
  await members.getByLabel("Role", { exact: true }).selectOption("member");
  await members.getByLabel("shop-web").selectOption("admin");
  await members.getByRole("button", { name: "Invite" }).click();
  await confirm(members, address);
  await expect(members.getByTestId("kept-change")).toHaveText(/press “Invite” again/);
  await expect(members.getByText(invited)).toHaveCount(0);
  await expect(members.getByLabel("Email address")).toHaveValue(invited);
  await expect(members.getByLabel("shop-web")).toHaveValue("admin");
  if (process.env.SHOTS) await members.screenshot({ path: `${process.env.SHOTS}/members.png` });
  await members.getByRole("button", { name: "Invite" }).click();
  await expect(members.getByText(invited)).toBeVisible();
  await other.close();
});
