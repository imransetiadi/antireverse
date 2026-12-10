// Slice 24a: a person signs in to the Console by a one-time code mailed to their address. The e2e API mails through
// its local SMTP server (fixtures/api-fixture-patches.ts), which writes every mail it receives to FAKE_MAIL_FILE; the
// journey reads its code there, as a person reads their inbox. Each journey signs in with an address of its own, so
// that it starts with no Organization and the sign-in lands on `/` (create or claim).
import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";
import { FAKE_MAIL_FILE } from "../playwright.config.ts";

/** A mail the fake SMTP server received. */
interface Mail {
  to: string[];
  data: string;
}

/** The sign-in mail's sentence with the code (apps/api/src/auth/sign-in.ts, `signInCodeMail`). */
const CODE_LINE = /Your Airverse sign-in code is ([0-9]{6})\./;
/** The code is mailed after the API's 202; one SMTP exchange on loopback, with margin. */
const MAIL_BUDGET_MS = 10_000;

let count = 0;

/** An address no other journey of this run signs in with. */
export function newAddress(label = "owner"): string {
  count += 1;
  return `${label}-${Date.now().toString(36)}-${count}@e2e.airverse.example`;
}

/** The code of the newest sign-in mail to `address`, or undefined before it arrives. */
export function codeMailedTo(address: string): string | undefined {
  let mails: Mail[];
  try {
    mails = JSON.parse(readFileSync(FAKE_MAIL_FILE as string, "utf8")) as Mail[];
  } catch {
    return undefined;
  }
  for (const mail of mails.filter((each) => each.to.includes(address)).reverse()) {
    const code = CODE_LINE.exec(mail.data)?.[1];
    if (code !== undefined) return code;
  }
  return undefined;
}

/**
 * Signs in on `/sign-in` with `address` and the code mailed to it, and waits for `/`, where a person without an
 * Organization creates or claims one. Returns the address.
 */
export async function signIn(page: Page, address: string = newAddress()): Promise<string> {
  await page.goto("/sign-in");
  await page.getByLabel("Email address").fill(address);
  await page.getByRole("button", { name: "Send code" }).click();
  await expect(page.getByTestId("signin-code-sent")).toBeVisible();
  await expect.poll(() => codeMailedTo(address), { timeout: MAIL_BUDGET_MS }).toMatch(/^[0-9]{6}$/);
  await page.getByLabel("Code", { exact: true }).fill(codeMailedTo(address) ?? "");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByTestId("signed-in-as")).toHaveText(`Signed in as ${address}`);
  return address;
}
