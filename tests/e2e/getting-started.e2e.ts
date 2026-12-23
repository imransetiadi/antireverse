// Slice 45: docs/getting-started.md, followed in the Console from the first page to a Rule in enforce. Whatever this
// journey fills in or presses, it takes by its name from the guide, where the names stand in bold, and in the guide's
// order. A step that the Console asks for and the guide leaves out stops the journey here, not a person on their first
// day (the review of slice 45 found three such steps by hand).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { codeAfter, codeMailedTo, newAddress } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

const guide = readFileSync(join(import.meta.dirname, "../../docs/getting-started.md"), "utf8")
  .replace(/^```[\s\S]*?^```$/gm, "")
  .replace(/`[^`\n]*`/g, "");
const names = [...guide.matchAll(/\*\*([^*\n]+)\*\*/g)].map((match) => match[1] as string);

test("Getting started says every step between the sign-in and a Rule in enforce", async ({ page }) => {
  test.setTimeout(120_000);
  let read = 0;
  /** The next place of the guide that names `name`. */
  const told = (name: string): string => {
    const at = names.indexOf(name, read);
    expect(at, `docs/getting-started.md does not say "${name}" after "${names[read - 1] ?? "its title"}"`).not.toBe(-1);
    read = at + 1;
    return name;
  };
  // What is folded away (safe mode has a reason of its own) is not what a person sees under that name.
  const fill = (name: string, value: string) =>
    page.getByLabel(told(name), { exact: true }).filter({ visible: true }).fill(value);
  const press = (name: string) => page.getByRole("button", { name: told(name), exact: true }).click();
  const follow = (name: string) =>
    page
      .getByRole("link", { name: told(name), exact: true })
      .first()
      .click();
  const heading = (name: string) => expect(page.getByRole("heading", { name: told(name), exact: true })).toBeVisible();

  // 2. Sign in and create an Organization.
  const address = newAddress();
  await page.goto("/");
  await fill("Email address", address);
  await press("Send code");
  const signInCode = await codeAfter(address, undefined);
  await fill("Code", signInCode);
  await press("Sign in");
  await heading("Create an organization");
  await fill("Organization name", "Acme");
  await press("Create organization");
  await heading("Admin key — shown once");
  await follow("Continue");

  // 3. Create an App.
  await heading("Apps");
  await follow("New App");
  await fill("App name", "shop-web");
  await press("Create App");
  await heading("Shield key — shown once");
  await follow("Open the Set up page");

  // 6. Block something.
  await follow("Policy");
  await heading("Add a Rule");
  await fill("Rule name", "Admin area");
  await fill("Path pattern", "/api/admin/**");
  await press("Add Rule");
  // A row of the table has the link; the step that asks for the reason has the button.
  await follow("Promote to enforce");
  await fill("Reason", "Nobody outside may read it");
  await press("Promote to enforce");
  await heading("Confirm it is you");
  expect(codeMailedTo(address)).toBe(signInCode);
  await press("Email me a code");
  await fill("Code of six digits", await codeAfter(address, signInCode));
  await press("Confirm");
  await expect(page.getByTestId("policy-version")).toHaveText("Version 1");
  await expect(page.getByTestId("confirm-reason")).toHaveValue("Nobody outside may read it");
  await press("Promote to enforce");
  await expect(page.getByTestId("policy-version")).toHaveText(told("Version 2"));
  await expect(page.getByTestId("rule-row").getByTestId("mode-tag")).toHaveText(told("Enforce"));
});
