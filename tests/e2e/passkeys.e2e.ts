// Slice 24b in a real browser: a member adds a passkey on Settings → Security (a virtual authenticator stands in for the
// device), then a sensitive act — making an admin key — sends them to the step-up page, where the passkey confirms it
// and the act goes through. The step-up by email code is the other way in. The journey opens the Console as `localhost`:
// a relying-party id must be a domain, and the e2e API trusts that origin (playwright.config.ts).
import { CONSOLE_PORT } from "./playwright.config.ts";
import { codeAfter, codeMailedTo, confirmHere, signIn } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

test.use({ baseURL: `http://localhost:${CONSOLE_PORT}` });

test("a member adds a passkey and confirms a sensitive act with it, or with an email code", async ({
  page,
  context,
}) => {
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

  // Without a passkey, the Security page says so; then one is added with the browser's own prompt.
  // Changing passkeys is a step-up act too, so that a stolen session cannot add its own: a code confirms first, and the
  // name is still there afterwards (slice 46).
  await page.goto("/settings/security");
  await expect(page.getByTestId("passkeys-empty")).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("Test device");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await confirmHere(page, address);
  await expect(page.getByTestId("kept-change")).toHaveText(/press “Add passkey” again\.$/);
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue("Test device");
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByTestId("add-passkey-message")).toHaveText("Passkey added.");
  await expect(page.getByTestId("kept-change")).toHaveCount(0);
  await expect(page.getByTestId("passkey-row")).toHaveCount(1);
  await expect(page.getByTestId("passkey-row")).toContainText("Test device");

  // A new session starts without a step-up.
  await page.getByRole("button", { name: "Sign out" }).click();
  // Wait for the sign-out to finish before signing in again, so that it cannot land after the new sign-in.
  await expect(page).toHaveURL(/\/sign-in/);
  await signInAgain(page, address);

  // A sensitive act asks for a step-up first: the page goes to /step-up and back.
  await page.goto("/settings/keys");
  await page.getByLabel("Name", { exact: true }).fill("CI deploy");
  await page.getByRole("button", { name: "Make key" }).click();
  await expect(page).toHaveURL(/\/step-up\?next=%2Fsettings%2Fkeys/);
  await page.getByRole("button", { name: "Use my passkey" }).click();
  await expect(page).toHaveURL(/\/settings\/keys$/);
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue("CI deploy");
  await page.getByRole("button", { name: "Make key" }).click();
  await expect(page.getByTestId("key-made")).toBeVisible();
  await expect(page.getByTestId("made-admin-key")).toHaveText(/^aro_/);

  // The passkey was used: the Security page shows when.
  await page.goto("/settings/security");
  await expect(page.getByTestId("passkey-row")).not.toContainText("Never");

  // Removing the passkey leaves the email code: a new session is asked again and confirms by a code mailed to it.
  await page.getByRole("button", { name: "Remove the passkey Test device" }).click();
  await expect(page.getByTestId("security-notice")).toHaveText("Passkey removed.");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/sign-in/);
  await signInAgain(page, address);
  await page.goto("/settings/keys");
  await page.getByLabel("Name", { exact: true }).fill("Second key");
  await page.getByRole("button", { name: "Make key" }).click();
  await expect(page).toHaveURL(/\/step-up\?next=%2Fsettings%2Fkeys/);
  await expect(page.getByText(/You have no passkey/)).toBeVisible();
  const sentBefore = codeMailedTo(address);
  await page.getByRole("button", { name: "Email me a code" }).click();
  await expect(page.getByText("A code was sent to your address.")).toBeVisible();
  await page.getByLabel("Code of six digits").fill(await codeAfter(address, sentBefore));
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page).toHaveURL(/\/settings\/keys$/);
});

/** Signs in again with an address that has an Organization: the sign-in lands on its Apps. */
async function signInAgain(page: import("@playwright/test").Page, address: string): Promise<void> {
  const earlier = codeMailedTo(address);
  await page.goto("/sign-in");
  await page.getByLabel("Email address").fill(address);
  await page.getByRole("button", { name: "Send code" }).click();
  await expect(page.getByTestId("signin-code-sent")).toBeVisible();
  // The newest mail is the one just asked for: wait until it differs from the code of the earlier sign-in.
  await page.getByLabel("Code", { exact: true }).fill(await codeAfter(address, earlier));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/apps/);
}
