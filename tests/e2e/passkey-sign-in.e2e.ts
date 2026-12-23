// Slice 24g in a real browser: a member adds a passkey, signs out, and signs in again with the passkey alone (no email,
// no code). A virtual authenticator with a resident key and user verification stands in for the device. The journey
// opens the Console as `localhost` (a relying-party id must be a domain).
import { CONSOLE_PORT } from "./playwright.config.ts";
import { signIn, stepUp } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

test.use({ baseURL: `http://localhost:${CONSOLE_PORT}` });

test("a member signs in with a passkey, without an email code", async ({ page, context }) => {
  const client = await context.newCDPSession(page);
  await client.send("WebAuthn.enable");
  await client.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  const address = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByTestId("organization-created")).toBeVisible();
  await page.getByRole("link", { name: "Continue" }).click();
  await stepUp(page, address, "/settings/security");
  await page.getByLabel("Name", { exact: true }).fill("Test device");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByTestId("add-passkey-message")).toHaveText("Passkey added.");

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/sign-in/);

  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page).not.toHaveURL(/\/sign-in/);
  // The session works: the Security page lists the passkey, and its use is shown.
  await page.goto("/settings/security");
  await expect(page.getByTestId("passkey-row")).toContainText("Test device");
  await expect(page.getByTestId("passkey-row")).not.toContainText("Never");
});
