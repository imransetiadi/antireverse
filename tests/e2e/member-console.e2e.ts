// Slice 26i in a real browser: a Member with an admin grant on one App uses the Console. Every page their bar offers
// opens (the session guard once sent a Member back to the Organization chooser from every page), they verify a host
// and launch a Campaign on it under Rules of Engagement that name neither the other App's host nor the contacts, a
// refused form keeps the App they chose, and once removed they are asked to choose an Organization again.
import { readFileSync, writeFileSync } from "node:fs";
import {
  AUDIT_REASON_HEADER,
  CreateAppResponseSchema,
  TargetResponseSchema,
  VerifyTargetResponseSchema,
} from "@antireverse/protocol";
import type { Page } from "@playwright/test";
import { API_URL, FAKE_DNS_FILE } from "./playwright.config.ts";
import { newAddress, signIn, stepUp, stepUpHere } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

const ALPHA_HOST = "alpha.member-e2e.io";
const NEW_HOST = "new.member-e2e.io";
const BETA_HOST = "beta.member-e2e.io";
const CONTACT = "security@member-e2e.io";

/** Publishes one TXT record in the stand-in DNS, keeping the records other journeys may have published. */
function publishTxt(name: string, value: string): void {
  let records: Record<string, string[][]> = {};
  try {
    records = JSON.parse(readFileSync(FAKE_DNS_FILE as string, "utf8")) as Record<string, string[][]>;
  } catch {
    records = {};
  }
  records[name] = [[value]];
  writeFileSync(FAKE_DNS_FILE as string, JSON.stringify(records));
}

async function post(key: string, path: string, body: unknown): Promise<unknown> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${key}`,
      "content-type": "application/json",
      [AUDIT_REASON_HEADER]: encodeURIComponent("Member journey"),
    },
    body: JSON.stringify(body),
  });
  expect(response.ok, `${path}: ${response.status}`).toBe(true);
  return response.json();
}

async function verifiedTarget(key: string, host: string, appId: string): Promise<string> {
  const { target, verification } = TargetResponseSchema.parse(await post(key, "/v1/targets", { host, app_id: appId }));
  publishTxt(verification.dns_name, verification.dns_value);
  const { result } = VerifyTargetResponseSchema.parse(await post(key, `/v1/targets/${target.id}/verify`, {}));
  expect(result.verified).toBe(true);
  return target.id;
}

/** The page is a signed-in page of the Organization, not the chooser and not the error screen. */
async function expectOpen(page: Page, path: RegExp): Promise<void> {
  await expect(page).toHaveURL(path);
  await expect(page.getByTestId("organization-name")).toHaveText("Acme Members");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
}

test("a Member of one App opens every page offered, launches a Campaign on their host, and keeps the App they chose", async ({
  page,
  browser,
}) => {
  test.setTimeout(180_000);

  // 1. The Owner: an Organization with two Apps, a verified host for each, and Rules that name both.
  const owner = await signIn(page);
  await page.getByLabel("Organization name").fill("Acme Members");
  await page.getByRole("button", { name: "Create organization" }).click();
  const adminKey = (await page.getByTestId("admin-key").textContent()) ?? "";
  expect(adminKey).toMatch(/^aro_[A-Za-z0-9_-]{43}$/);
  await page.getByRole("link", { name: "Continue" }).click();
  const alpha = CreateAppResponseSchema.parse(await post(adminKey, "/v1/apps", { name: "Alpha" })).app.id;
  const beta = CreateAppResponseSchema.parse(await post(adminKey, "/v1/apps", { name: "Beta" })).app.id;
  const alphaTarget = await verifiedTarget(adminKey, ALPHA_HOST, alpha);
  const betaTarget = await verifiedTarget(adminKey, BETA_HOST, beta);
  await post(adminKey, "/v1/rules-of-engagement", {
    scope: [alphaTarget, betaTarget],
    exclusions: ["/admin"],
    intensity: "passive",
    window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" },
    contacts: [CONTACT],
    confirm: "I authorise passive testing",
  });

  // 2. The Owner invites a Member with an admin grant on Alpha.
  const address = newAddress("member");
  await stepUp(page, owner, "/settings/members");
  const invite = page.getByTestId("invite-form");
  await invite.getByLabel("Email address").fill(address);
  await invite.locator("#invite-role").selectOption("member");
  await invite.getByLabel("Alpha").selectOption("admin");
  await invite.getByRole("button").click();
  await expect(page.getByTestId("invitation-row")).toContainText(address);

  // 3. The Member signs in, accepts and lands in the Organization.
  const context = await browser.newContext();
  const member = await context.newPage();
  await signIn(member, address);
  await member.getByRole("button", { name: "Accept: join Acme Members" }).click();
  await expect(member.getByTestId("invitation-list")).toHaveCount(0);
  if (!/\/apps$/.test(member.url())) await member.getByRole("button", { name: "Open Acme Members" }).click();
  await expectOpen(member, /\/apps$/);
  await expect(member.getByRole("main")).toContainText("Alpha");
  await expect(member.getByRole("main")).not.toContainText("Beta");

  // 4. Every link of the bar opens.
  const sections = await member
    .locator('[data-testid^="nav-"]')
    .evaluateAll((links) => links.map((link) => link.getAttribute("href") ?? ""));
  expect(sections.length).toBeGreaterThanOrEqual(8);
  expect(sections).toContain("/settings/security");
  for (const href of sections) {
    await member.goto(href);
    await expectOpen(member, new RegExp(`${href}$`));
  }

  // 5. A refused host keeps the App chosen; the corrected one is Alpha's, and the Member verifies it.
  await member.goto("/prove/targets");
  await member.getByTestId("target-host-input").fill(`https://${NEW_HOST}/`);
  await member.getByTestId("target-add").click();
  await expect(member.getByTestId("error-summary")).toBeVisible();
  await expect(member.locator("#target-app")).toHaveValue(alpha);
  await member.getByTestId("target-host-input").fill(NEW_HOST);
  await member.getByTestId("target-add").click();
  await member.waitForURL(/\/prove\/targets\/tgt_[0-9a-f]{24}$/);
  await expectOpen(member, /\/prove\/targets\/tgt_/);
  publishTxt(`_airverse-challenge.${NEW_HOST}`, (await member.getByTestId("prove-dns-value").textContent()) ?? "");
  await member.getByTestId("target-verify").click();
  await expect(member.getByTestId("target-status")).toHaveAttribute("data-status", "verified");
  // Alpha's host is in the scope of the Rules, so the Member is not offered its removal.
  await member.goto(`/prove/targets/${alphaTarget}`);
  await expect(member.getByTestId("target-in-scope")).toBeVisible();

  // 6. A new Campaign: Alpha's host in scope only, the limits it runs under, nobody's address.
  await member.goto("/prove/campaigns/new");
  await stepUpHere(member, address);
  await expect(member.getByTestId("campaign-phrase")).toHaveText([`I authorise a test of ${ALPHA_HOST}`]);
  await expect(member.getByTestId("campaign-rules-intensity")).toHaveText("passive");
  await expect(member.getByTestId("campaign-rules-exclusion")).toHaveText(["/admin"]);
  const html = await member.content();
  for (const hidden of [BETA_HOST, betaTarget, CONTACT]) expect(html).not.toContain(hidden);
  await member.getByLabel("Type the phrase to authorise").fill(`I authorise a test of ${ALPHA_HOST}`);
  await member.getByRole("radio", { name: "A staging or test system" }).check();
  await member.getByLabel("Reason").fill("Member journey");
  await member.getByTestId("campaign-launch").click();
  await member.waitForURL(/\/prove\/campaigns\/cmp_[0-9a-f]{24}$/);
  await expect(member.getByRole("heading", { level: 1 })).toHaveText(`Campaign against ${ALPHA_HOST}`);

  // 7. Their only grant revoked: every page still opens and says so, none claims that the API is down.
  await page.goto("/settings/members");
  const access = page.getByTestId("member-apps");
  await access.locator("summary").click();
  await access.getByLabel(`Role of ${address} on Alpha`).selectOption("none");
  await access.getByRole("listitem").filter({ hasText: "Alpha" }).getByRole("button").click();
  await expect(access.locator("summary")).toContainText("0");
  for (const href of sections) {
    await member.goto(href);
    await expectOpen(member, new RegExp(`${href}$`));
    if (href !== "/settings/security") await expect(member.getByTestId("no-app-access")).toBeVisible();
  }

  // 8. Removed from the Organization: the next page asks them to choose again.
  await page.getByRole("button", { name: `Remove ${address}` }).click();
  await expect(page.getByTestId("member-row").filter({ hasText: address })).toHaveCount(0);
  await member.goto("/apps");
  await expect(member).toHaveURL(/\/\?switch=1$/);
  await context.close();
});
