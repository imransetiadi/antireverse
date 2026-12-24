// Slice 56 in a real browser: a server that still runs Shield 0.2.0 reports to the API, and the Console says so on the
// App's pages, in the list of Apps and on Set up, with the way to the newest version. A second App that runs the newest
// one is told nothing.
import { EXAMPLE_SHIELD_EVENT } from "@antireverse/protocol";
import { RELEASED_VERSION } from "../../apps/console/src/lib/released-version.ts";
import { post } from "./support/api.ts";
import { signIn } from "./support/sign-in.ts";
import { expect, test } from "./support/test.ts";

/** One batch as a Shield of `version` sends it. */
const report = (shieldKey: string, version: string, id: string) => {
  const event = { ...EXAMPLE_SHIELD_EVENT, event_id: id, ts: new Date().toISOString() };
  return post(shieldKey, "/v1/events", { protocol: 1, sdk: { name: "shield-node", version }, events: [event] });
};

test("an App whose server runs a Shield with a known hole is told what it is and how to upgrade", async ({ page }) => {
  await signIn(page);
  await page.getByLabel("Organization name").fill("Outdated");
  await page.getByRole("button", { name: "Create organization" }).click();
  const adminKey = (await page.getByTestId("admin-key").textContent()) ?? "";
  const make = (name: string) =>
    post(adminKey, "/v1/apps", { name, environment: "production" }) as Promise<{
      app: { id: string };
      shield_key: { key: string };
    }>;
  const [left, upgraded] = [await make("left-behind"), await make("up-to-date")];
  await report(left.shield_key.key, "0.2.0", "01a1c486-c94b-7c3a-9f21-5d8e6a0b1c01");
  await report(upgraded.shield_key.key, RELEASED_VERSION, "01a1c486-c94b-7c3a-9f21-5d8e6a0b1c02");

  // The list of Apps: a word at the one, none at the other.
  await page.goto("/apps");
  const word = page.getByTestId("app-shield-upgrade");
  await expect(word).toHaveCount(1);
  await expect(
    page.getByTestId("app-row").filter({ hasText: "left-behind" }).getByTestId("app-shield-upgrade"),
  ).toHaveText("Upgrade Shield");

  // A page of the App that somebody opened for something else.
  await page.goto(`/apps/${left.app.id}/live`);
  const notice = page.getByRole("region", { name: "Upgrade Shield" });
  await expect(notice).toContainText("production runs Shield 0.2.0, with a known security hole.");
  await expect(notice).toContainText("Closed in 0.3.0:");
  await page.goto(`/apps/${upgraded.app.id}/live`);
  await expect(page.getByTestId("app-nav")).toBeVisible();
  await expect(notice).toHaveCount(0);

  // The way to the versions and the command.
  await page.goto(`/apps/${left.app.id}/policy`);
  await notice.getByRole("link", { name: "How to upgrade" }).click();
  await page.waitForURL(/\/setup#shield-versions$/);
  const versions = page.getByRole("region", { name: "Shield versions", exact: true });
  await expect(versions).toBeInViewport();
  await expect(versions).toContainText(`npm install --save-exact @antireverse/shield-node@${RELEASED_VERSION}`);
  await expect(versions.getByTestId("shield-version-row")).toHaveCount(1);

  // The server is deployed again with the newest version: both have run within the hour.
  await report(left.shield_key.key, RELEASED_VERSION, "01a1c486-c94b-7c3a-9f21-5d8e6a0b1c03");
  await page.reload();
  const rows = versions.getByTestId("shield-version-row");
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("Runs now, the newest version this Console knows");
  await expect(rows.last()).toContainText("Runs now, with a known security hole");
});
