// Slice 46 in a real browser: a sensitive change that needs "Confirm it is you" first is there again afterwards, filled
// in and not sent. Three forms unlike each other: one folded away that asks for the Environment by name (safe mode), one
// whose action answers with a redirect (an invitation), and one that a press opens in the page (a shorter retention). A
// Rule's promotion is in getting-started.e2e.ts, a passkey in passkeys.e2e.ts.
import { codeAfter, codeMailedTo, confirmHere, newAddress, signIn } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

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
  await confirmHere(page, address);
  const back = page.getByTestId("kept-change");
  await expect(back).toHaveText(/Nothing has been changed yet: fill in what is empty.*“Turn on safe mode” again\.$/);
  await expect(back).toBeFocused();
  await expect(page.getByTestId("switches-banner")).toHaveCount(0);
  await expect(safeMode.getByLabel("Reason")).toHaveValue("Support cannot work");
  // What confirms the change itself is asked again, as after every refusal.
  await expect(safeMode.getByLabel("Type development to confirm")).toHaveValue("");
  await safeMode.getByLabel("Type development to confirm").fill("development");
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
  await confirmHere(members, address);
  await expect(members.getByTestId("kept-change")).toHaveText(/press “Invite” again/);
  await expect(members.getByText(invited)).toHaveCount(0);
  await expect(members.getByLabel("Email address")).toHaveValue(invited);
  await expect(members.getByLabel("shop-web")).toHaveValue("admin");
  await members.getByRole("button", { name: "Invite" }).click();
  await expect(members.getByText(invited)).toBeVisible();
  await other.close();
});

test("a confirmation that a press had opened in the page is open again, with what was typed", async ({ page }) => {
  const address = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme");
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByRole("link", { name: "Data controls" }).click();
  await page.getByTestId("retention-select").selectOption("7");
  await page.getByTestId("retention-save").click();
  const step = page.getByTestId("retention-confirm");
  await step.getByLabel("Reason").fill("Less is kept");
  await step.getByRole("button", { name: "Shorten retention" }).click();
  await confirmHere(page, address);
  await expect(step.getByTestId("kept-change")).toHaveText(/press “Shorten retention” again\.$/);
  await expect(step.getByLabel("Reason")).toHaveValue("Less is kept");
  await expect(page.getByTestId("retention-select")).toHaveValue("7");
  await expect(page.getByTestId("retention-done")).toHaveCount(0);
  await step.getByRole("button", { name: "Shorten retention" }).click();
  await expect(page.getByTestId("retention-done")).toBeVisible();
  await expect(page.getByTestId("kept-change")).toHaveCount(0);
});
