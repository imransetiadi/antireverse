import type { SafeModeReminderAlert } from "@antireverse/protocol";
import { verifyWebhookSignature } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { OwnedDb } from "../src/db/db.ts";
import type { AlertFetch } from "../src/notify/notifier.ts";
import { createReminderDelivery, createSafeModeReminders, type SafeModeReminder } from "../src/switches/reminder.ts";
import {
  bearer,
  createAppFor,
  createOrganization,
  json,
  makeTestApi,
  put,
  type TestApi,
  withReason,
} from "./helpers.ts";

// Slice 18i, step C (D-200): safe mode holds until a person lifts it; once it has held 24 hours, a reminder goes out,
// and then once a day while it holds — global safe mode and every App Environment's App safe mode alike. Fake clock.

const T0 = Date.parse("2026-12-09T10:00:00.000Z");
const HOUR = 3_600_000;
const OPS = "ops-token-for-the-reminder-tests-01";

describe("the safe-mode reminder (D-200)", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  const service: CampaignService & { enabled: boolean } = {
    enabled: true,
    wake: () => {},
    abort: async () => {},
    isActive: () => false,
    cut: async () => {},
    operatorStop: async () => 0,
    activeCount: async () => 0,
  };
  const sent: SafeModeReminder[] = [];
  let reminders: ReturnType<typeof createSafeModeReminders>;
  let organizationId: string;
  let appId: string;
  let adminKey: string;

  beforeAll(async () => {
    api = await makeTestApi({ now, opsToken: OPS, campaigns: service, opsFanout: { kick: () => {} } });
    const organization = await createOrganization(api, "Reminded");
    adminKey = organization.admin_key.key;
    organizationId = organization.organization.id;
    appId = (await createAppFor(api, adminKey, { name: "Shop", environment: "production" })).app.id;
    reminders = createSafeModeReminders({ db: api.db as OwnedDb, now, remind: (reminder) => sent.push(reminder) });
  });
  afterAll(async () => {
    await api.close();
  });

  const at = async (ms: number) => {
    clock.ms = T0 + ms;
    sent.length = 0;
    await reminders.runOnce();
    return [...sent];
  };

  it("none before 24 hours; one when 24 hours have passed; then one a day while it holds", async () => {
    // Global safe mode at T0, the App's production at T0 + 1 h.
    expect((await api.app.request("/v1/ops/safe-mode/enable", json({ reason: "Release 7" }, bearer(OPS)))).status).toBe(
      200,
    );
    clock.ms = T0 + HOUR;
    const thrown = await api.app.request(
      `/v1/apps/${appId}/environments/production/safe-mode`,
      put({ on: true }, withReason(bearer(adminKey))),
    );
    expect(thrown.status).toBe(200);

    expect(await at(2 * HOUR)).toEqual([]);
    expect(await at(23 * HOUR)).toEqual([]);
    expect(await at(24 * HOUR + 1_000)).toEqual([
      { scope: "global", since: new Date(T0).toISOString(), days: 1, reason: "Release 7" },
    ]);
    // An hour later the App's has held 24 hours; the global one is not repeated.
    expect(await at(25 * HOUR + 1_000)).toEqual([
      {
        scope: "app",
        since: new Date(T0 + HOUR).toISOString(),
        days: 1,
        reason: "Test change",
        organization_id: organizationId,
        app_id: appId,
        environment: "production",
        held_by: "admin_key",
      },
    ]);
    expect(await at(26 * HOUR)).toEqual([]);
    expect(await at(47 * HOUR)).toEqual([]);
    expect((await at(48 * HOUR + 1_000)).map((reminder) => [reminder.scope, reminder.days])).toEqual([["global", 2]]);
    expect((await at(49 * HOUR + 1_000)).map((reminder) => [reminder.scope, reminder.days])).toEqual([["app", 2]]);
  });

  it("a lifted safe mode is not reminded of; runs missed for days send one reminder, not one per missed day", async () => {
    clock.ms = T0 + 50 * HOUR;
    expect(
      (await api.app.request("/v1/ops/safe-mode/disable", json({ reason: "Release 7 rolled back" }, bearer(OPS))))
        .status,
    ).toBe(200);
    expect((await at(96 * HOUR + 1_000)).map((reminder) => [reminder.scope, reminder.days])).toEqual([["app", 3]]);
    expect(await at(96 * HOUR + 1_800_000)).toEqual([]);
  });

  // Review L2: the day last reminded of is stored per period, not held in memory, so a process down across a day's
  // boundary still sends that day's reminder when it starts again, and a restart never sends one twice.
  it("a restart across the day boundary still sends that day's reminder, once", async () => {
    clock.ms = T0 + 97 * HOUR;
    expect((await api.app.request("/v1/ops/safe-mode/enable", json({ reason: "Release 8" }, bearer(OPS)))).status).toBe(
      200,
    );
    const since = clock.ms;
    const instance = () => createSafeModeReminders({ db: api.db as OwnedDb, now, remind: (r) => sent.push(r) });
    const runAt = async (ms: number) => {
      clock.ms = since + ms;
      sent.length = 0;
      await instance().runOnce();
      return sent.filter((r) => r.scope === "global").map((r) => r.days);
    };
    expect(await runAt(23 * HOUR)).toEqual([]);
    // Down from 23 h to 25 h: the process that starts at 25 h sends day 1.
    expect(await runAt(25 * HOUR)).toEqual([1]);
    // Started again a minute later: not again.
    expect(await runAt(25 * HOUR + 60_000)).toEqual([]);
    expect(await runAt(49 * HOUR)).toEqual([2]);
    expect(await runAt(49 * HOUR + 60_000)).toEqual([]);
  });
});

// Where a reminder goes: always a log line; global safe mode's also to the operator webhook, signed like the SLO and
// spend alerts, three attempts. An App Environment's (D-211, the owner) to its Organization's alert channels as a
// `safe_mode.reminder` alert, and also to the operator webhook when the operator holds it.
describe("the reminder's delivery", () => {
  const GLOBAL: SafeModeReminder = { scope: "global", since: "2026-12-09T10:00:00.000Z", days: 2, reason: "Release 7" };
  const APP: SafeModeReminder = {
    scope: "app",
    since: "2026-12-09T11:00:00.000Z",
    days: 1,
    reason: "Checkout",
    organization_id: "org_0123456789abcdef01234567",
    app_id: "app_0123456789abcdef01234567",
    environment: "production",
    held_by: "admin_key",
  };
  function delivery(webhook: { url: string; secret: string | null } | null, statuses: number[] = [200]) {
    const toChannels: [SafeModeReminderAlert, string][] = [];
    const lines: string[] = [];
    const posts: { body: string; headers: Record<string, string> }[] = [];
    const fetch: AlertFetch = async (_url, init) => {
      posts.push({ body: String(init.body), headers: init.headers as Record<string, string> });
      return { status: statuses[Math.min(posts.length - 1, statuses.length - 1)] as number, body: null };
    };
    const made = createReminderDelivery({
      webhook,
      logger: { info: (line) => void lines.push(line), warn: (line) => void lines.push(line) },
      now: () => new Date(T0),
      fetch,
      resolve: async () => [{ address: "10.0.0.7", family: 4 }],
      sleep: async () => {},
      notifier: { safeModeReminder: (reminder, organizationId) => void toChannels.push([reminder, organizationId]) },
    });
    return { ...made, lines, posts, toChannels };
  }

  it("logs every reminder; posts global safe mode's to the operator webhook, signed", async () => {
    const d = delivery({ url: "https://ops.example.test/hook", secret: "s".repeat(32) });
    d.remind(GLOBAL);
    d.remind(APP);
    await d.flush();
    expect(d.lines.filter((line) => line.startsWith("safe mode reminder scope="))).toEqual([
      "safe mode reminder scope=global days=2 since=2026-12-09T10:00:00.000Z",
      "safe mode reminder scope=app days=1 since=2026-12-09T11:00:00.000Z app=app_0123456789abcdef01234567 environment=production",
    ]);
    expect(d.posts).toHaveLength(1);
    // D-211: the App Environment's goes to its Organization's alert channels.
    expect(d.toChannels).toEqual([
      [
        {
          app_id: APP.app_id,
          environment: "production",
          since: APP.since,
          days: 1,
          reason: "Checkout",
          held_by: "admin_key",
        },
        APP.organization_id,
      ],
    ]);
    const post = d.posts[0] as (typeof d.posts)[number];
    expect(JSON.parse(post.body)).toEqual({
      type: "platform.safe_mode.reminder",
      since: GLOBAL.since,
      days: 2,
      reason: "Release 7",
      at: new Date(T0).toISOString(),
    });
    expect(
      verifyWebhookSignature("s".repeat(32), post.headers["ar-signature"] as string, post.body, Math.floor(T0 / 1_000)),
    ).toBe(true);
  });

  // D-211: when the operator holds an App Environment's safe mode, the operator is reminded too; global safe mode's
  // reminder never goes to a tenant's channels.
  it("an operator-held App safe mode is also posted to the operator webhook; global never to the channels", async () => {
    const d = delivery({ url: "https://ops.example.test/hook", secret: null });
    d.remind({ ...APP, held_by: "operator" });
    d.remind(GLOBAL);
    await d.flush();
    expect(d.toChannels.map(([reminder, org]) => [reminder.held_by, org])).toEqual([["operator", APP.organization_id]]);
    expect(d.posts.map((post) => JSON.parse(post.body))).toEqual([
      {
        type: "app.safe_mode.reminder",
        organization_id: APP.organization_id,
        app_id: APP.app_id,
        environment: "production",
        since: APP.since,
        days: 1,
        reason: "Checkout",
        held_by: "operator",
        at: new Date(T0).toISOString(),
      },
      expect.objectContaining({ type: "platform.safe_mode.reminder" }),
    ]);
  });

  it("tries three times, then logs the failure; without a webhook only the log", async () => {
    const failing = delivery({ url: "https://ops.example.test/hook", secret: null }, [500]);
    failing.remind(GLOBAL);
    await failing.flush();
    expect(failing.posts).toHaveLength(3);
    expect(failing.lines.at(-1)).toMatch(/^safe mode reminder webhook .*outcome=failed status=500$/);
    const none = delivery(null);
    none.remind(GLOBAL);
    await none.flush();
    expect(none.posts).toEqual([]);
  });
});
