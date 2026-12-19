// Slice 24d in a real browser: a member signed in on two browsers sees both sessions on Settings → Security, signs out
// of all the others from one of them, and the other browser is signed out at its next page. A step-up then replaces the
// token of the session in use (rotation) and the page keeps working.
import { expect, test } from "@playwright/test";
import { codeMailedTo, signIn, stepUp } from "./support/sign-in.ts";

test("a member lists their sessions, ends the others, and keeps working after a rotation", async ({
  page,
  browser,
}) => {
  const address = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByTestId("organization-created")).toBeVisible();
  await page.getByRole("link", { name: "Continue" }).click();

  // A second browser signs in with a fresh code for the same address.
  const other = await (await browser.newContext({ baseURL: page.url().split("/").slice(0, 3).join("/") })).newPage();
  const earlier = codeMailedTo(address);
  await other.goto("/sign-in");
  await other.getByLabel("Email address").fill(address);
  await other.getByRole("button", { name: "Send code" }).click();
  await expect(other.getByTestId("signin-code-sent")).toBeVisible();
  await expect.poll(() => codeMailedTo(address), { timeout: 10_000 }).not.toBe(earlier);
  await other.getByLabel("Code", { exact: true }).fill(codeMailedTo(address) ?? "");
  await other.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(other).not.toHaveURL(/\/sign-in/);

  // 1. Both sessions are listed; the one in use is marked and has no End button.
  await page.goto("/settings/security");
  const rows = page.getByTestId("session-row");
  await expect(rows).toHaveCount(2);
  await expect(page.locator('[data-testid="session-row"][data-current="true"]')).toHaveCount(1);
  await expect(page.getByRole("button", { name: /^End the session started/ })).toHaveCount(1);

  // 2. Signing out of the others leaves this one; the other browser is sent to sign in.
  await page.getByTestId("sessions-end-others").click();
  await expect(page.getByTestId("security-notice")).toHaveText("Every other session ended.");
  await expect(rows).toHaveCount(1);
  await other.goto("/settings/security");
  await expect(other).toHaveURL(/\/sign-in/);

  // 3. A step-up gives this session a new token; the page still works and still shows one session, this one.
  await stepUp(page, address, "/settings/security");
  await page.reload();
  await expect(rows).toHaveCount(1);
  await expect(page.locator('[data-testid="session-row"][data-current="true"]')).toHaveCount(1);
});
