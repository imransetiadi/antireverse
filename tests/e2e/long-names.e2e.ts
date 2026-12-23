// Slice 42: names that a customer chose are long, and in one word more often than not. Every page that shows one still
// fits a phone, and large text, and the keyboard still reaches what stands beside it: the journey opens each page, and
// support/accessibility.ts looks at it.
import { CreateAppResponseSchema, LIMITS } from "@antireverse/protocol";
import { SDK_NAME, SDK_VERSION } from "@antireverse/shield-node";
import { API_URL } from "./playwright.config.ts";
import { post, uuidv7, verifiedTarget } from "./support/api.ts";
import { newAddress, signIn, stepUp } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

const longest = (word: string, length: number): string => word.repeat(Math.ceil(length / word.length)).slice(0, length);

const APP = longest("payments_gateway_production_", LIMITS.nameMax);
const LABEL = longest("customerportal", 60);
const HOST = `gateway.${LABEL}.${LABEL}.e2e.io`;
const CHANNEL = longest("security_operations_center_", LIMITS.nameMax);
const ROUTE = `/api/${longest("internaladministration", 200)}/:id`;

/** Twenty enforced blocks of one network: an Incident about a long route. */
async function postBlocked(shieldKey: string): Promise<void> {
  const now = Date.now();
  const events = Array.from({ length: 20 }, (_, i) => ({
    event_id: uuidv7(now + i),
    ts: new Date(now + i).toISOString(),
    type: "request.decision",
    surface: "api",
    request: { method: "GET", route: ROUTE, status: 403, latency_ms: 1 },
    decision: { action: "block", mode: "enforce", rule_id: "rul_0123456789abcdef01234567", policy_version: 1 },
    actor: { ip_prefix: "2001:db8:aaaa::/48" },
    signals: [],
  }));
  const response = await fetch(`${API_URL}/v1/events`, {
    method: "POST",
    headers: { authorization: `Bearer ${shieldKey}`, "content-type": "application/json" },
    body: JSON.stringify({ protocol: 1, sdk: { name: SDK_NAME, version: SDK_VERSION }, events }),
  });
  expect(response.status, await response.text()).toBe(202);
}

test("every page holds the longest names", async ({ page }) => {
  test.setTimeout(180_000);
  const owner = await signIn(page);
  await page.getByLabel("Organization name").fill(longest("Unbroken", LIMITS.nameMax));
  await page.getByRole("button", { name: "Create organization" }).click();
  const adminKey = (await page.getByTestId("admin-key").textContent()) ?? "";
  await page.getByRole("link", { name: "Continue" }).click();
  await expect(page).toHaveURL(/\/apps$/);

  const { app, shield_key } = CreateAppResponseSchema.parse(await post(adminKey, "/v1/apps", { name: APP }));
  const target = await verifiedTarget(adminKey, HOST, app.id);
  await post(adminKey, "/v1/alert-channels", { kind: "email", name: CHANNEL, recipients: [`${LABEL}@e2e.io`] });
  await post(adminKey, "/v1/allowlist", { cidr: "2001:db8:bbbb::/48", note: CHANNEL, app_id: app.id });
  await postBlocked(shield_key.key);

  await stepUp(page, owner, "/settings/members");
  const invite = page.getByTestId("invite-form");
  await invite.getByLabel("Email address").fill(newAddress(LABEL.slice(0, 40)));
  await invite.locator("#invite-role").selectOption("member");
  await invite.getByLabel(APP).selectOption("admin");
  await invite.getByRole("button").click();
  await expect(page.getByTestId("invitation-row")).toContainText(LABEL.slice(0, 40));

  await page.goto(`/apps/${app.id}/policy?environment=development`);
  await page.getByLabel("Rule name").fill(CHANNEL);
  await page.getByLabel("Path pattern").fill(ROUTE.replace("/:id", "/**"));
  await page.getByRole("button", { name: "Add Rule" }).click();
  await expect(page.getByTestId("rule-row")).toContainText(CHANNEL);
  await page.getByTestId("rule-promote").click();
  // The question that a row opens is as wide as the region on a phone, and not as the table; it stays in view.
  const confirm = page.getByTestId("policy-confirm");
  await expect(confirm).toBeVisible();
  const size = page.viewportSize() ?? { width: 1280, height: 720 };
  await page.setViewportSize({ width: 320, height: 640 });
  for (const scrolled of [0, 500]) {
    await confirm.evaluate((panel, left) => panel.closest(".overflow-x-auto")?.scrollTo(left, 0), scrolled);
    const box = await confirm.boundingBox();
    expect(box?.x, `scrolled by ${scrolled}`).toBeGreaterThanOrEqual(0);
    expect((box?.x ?? 0) + (box?.width ?? 0), `scrolled by ${scrolled}`).toBeLessThanOrEqual(320);
  }
  await page.setViewportSize(size);

  for (const path of [
    "/apps",
    ...["setup", "live", "policy", "builds", "containment", "findings"].map((part) => `/apps/${app.id}/${part}`),
    "/prove/targets",
    `/prove/targets/${target}`,
    "/prove/rules-of-engagement/new",
    "/settings/alerts",
    "/settings/allowlist",
    "/settings/keys",
    "/settings/audit",
    "/settings/usage",
    "/settings/security",
    "/settings/data",
  ]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  }

  await post(adminKey, "/v1/rules-of-engagement", {
    scope: [target],
    exclusions: [ROUTE.replace("/:id", "")],
    intensity: "passive",
    window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" },
    contacts: [`${LABEL}@e2e.io`],
    confirm: "I authorise passive testing",
  });
  await page.goto("/prove/rules-of-engagement");
  await page.goto("/prove/campaigns/new");
  await expect(page.getByText(HOST).first()).toBeVisible();

  await expect(async () => {
    await page.goto("/incidents");
    await expect(page.getByTestId("incident-row")).toHaveCount(1, { timeout: 1_000 });
  }).toPass({ timeout: 15_000 });
  await page.getByTestId("incident-link").click();
  await expect(page.getByTestId("incident-evidence")).toContainText(ROUTE);
});
