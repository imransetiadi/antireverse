import { AlertDeliverySchema, type SafeModeReminderAlert, WebhookAlertPayloadSchema } from "@antireverse/protocol";
import { generateSigningSecret, newId, verifyWebhookSignature } from "@antireverse/protocol/server";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { decodeQuotedPrintable, safeModeReminderMail } from "../src/mail/message.ts";
import type { MailEnvelope } from "../src/mail/smtp.ts";
import { type AlertFetch, createNotifier } from "../src/notify/notifier.ts";
import { insertChannel, insertRecipients } from "../src/stores/alert-channels.ts";
import { captureLogger, createAppFor, createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 18i, D-211 (the owner): an App Environment's safe mode that has held a whole number of days is reminded of on
// the Organization's alert channels — a signed webhook (`safe_mode.reminder`), Slack and email — as a new kind of alert.
// One attempt plus retries like an Incident's alert, each recorded (no Incident: `incident_id` null).

const T0 = Date.parse("2026-12-11T10:30:00.000Z");
const CONSOLE = "https://console.airverse.example";
const SENDER = { address: "alerts@airverse.example", name: "Airverse" };

describe("the safe-mode reminder on the alert channels (D-211)", () => {
  let api: TestApi;
  const now = () => new Date(T0);
  let organizationId: string;
  let appId: string;
  let reminder: SafeModeReminderAlert;
  const logger = captureLogger();
  const posts: { url: string; body: string; headers: Record<string, string> }[] = [];
  const fetch: AlertFetch = async (url, init) => {
    posts.push({ url, body: String(init.body), headers: init.headers as Record<string, string> });
    return { status: 200, body: null };
  };
  const batches: MailEnvelope[][] = [];
  const mailer = {
    async send(messages: readonly MailEnvelope[]) {
      batches.push([...messages]);
      return messages.map(() => ({ ok: true, code: 250 }));
    },
  };

  beforeAll(async () => {
    api = await makeTestApi({ now });
    const a = await createOrganization(api, "Reminded");
    organizationId = a.organization.id;
    appId = (await createAppFor(api, a.admin_key.key, { name: "Shop <!here> & co" })).app.id;
    reminder = {
      app_id: appId,
      environment: "production",
      since: "2026-12-09T10:00:00.000Z",
      days: 2,
      reason: "Rule blocks real users at checkout",
      held_by: "operator",
    };
  });
  afterEach(async () => {
    posts.length = 0;
    batches.length = 0;
    await api.db.tx({ organizationId }, (q) => q.query("DELETE FROM alert_channels"));
  });
  afterAll(async () => {
    await api.close();
  });

  const notifier = () =>
    createNotifier({
      db: api.db,
      now,
      consoleUrl: CONSOLE,
      fetch,
      resolve: async () => [{ address: "203.0.113.9", family: 4 }],
      allowPrivate: true,
      logger,
      email: { mailer, sender: SENDER },
      sleep: async () => {},
    });

  async function channel(kind: "webhook" | "slack", url: string) {
    const id = newId("chn");
    const signingSecret = kind === "webhook" ? generateSigningSecret() : null;
    await api.db.tx({ organizationId }, (q) =>
      insertChannel(q, { id, organizationId, kind, name: kind, url, signingSecret }),
    );
    return { id, signingSecret };
  }

  it("posts a signed safe_mode.reminder to a webhook channel and records the delivery without an Incident", async () => {
    const hook = await channel("webhook", "https://hooks.example.test/ar");
    const n = notifier();
    n.safeModeReminder(reminder, organizationId);
    await n.drain();
    expect(posts).toHaveLength(1);
    const post = posts[0] as (typeof posts)[number];
    const payload = WebhookAlertPayloadSchema.parse(JSON.parse(post.body));
    expect(payload).toEqual({
      type: "safe_mode.reminder",
      incident: null,
      console_url: `${CONSOLE}/apps/${appId}/policy`,
      reminder,
    });
    expect(
      verifyWebhookSignature(
        hook.signingSecret as string,
        post.headers["ar-signature"] as string,
        post.body,
        Math.floor(T0 / 1_000),
      ),
    ).toBe(true);
    const { rows } = await api.db.tx({ organizationId }, (q) =>
      q.query<Record<string, unknown> & { at: Date }>("SELECT * FROM alert_deliveries WHERE channel_id = $1", [
        hook.id,
      ]),
    );
    expect(rows.map((row) => AlertDeliverySchema.parse({ ...row, at: row.at.toISOString() }))).toEqual([
      expect.objectContaining({ incident_id: null, attempt: 1, outcome: "delivered", status_code: 200 }),
    ]);
  });

  it("tells a Slack channel in one escaped line, naming the App, the days and the reason", async () => {
    await channel("slack", "https://hooks.slack.example.test/services/x");
    const n = notifier();
    n.safeModeReminder(reminder, organizationId);
    await n.drain();
    expect(posts).toHaveLength(1);
    const text = JSON.parse((posts[0] as (typeof posts)[number]).body).text as string;
    expect(text).toBe(
      `Safe mode reminder — Shop &lt;!here&gt; &amp; co (production) has been in safe mode for 2 days, since 2026-12-09 10:00:00 UTC: every Rule and Virtual patch only observes; Containments still block. Only the Airverse operator can lift it. Reason: Rule blocks real users at checkout. ${CONSOLE}/apps/${appId}/policy`,
    );
  });

  it("tells a Slack channel that a member can lift a safe mode of the Organization, as the mail does (slice 27b)", async () => {
    await channel("slack", "https://hooks.slack.example.test/services/x");
    const n = notifier();
    n.safeModeReminder({ ...reminder, held_by: "user" }, organizationId);
    await n.drain();
    expect(JSON.parse((posts[0] as (typeof posts)[number]).body).text).toContain(
      "A member or an admin key of this Organization, or the Airverse operator, can lift it.",
    );
  });

  it("mails the confirmed recipients of an email channel", async () => {
    const id = newId("chn");
    await api.db.tx({ organizationId }, async (q) => {
      await insertChannel(q, { id, organizationId, kind: "email", name: "Mail", url: null, signingSecret: null });
      await insertRecipients(q, { organizationId, channelId: id, addresses: ["ops@example.com"] });
    });
    await api.db.owner((q) =>
      q.query("UPDATE alert_recipients SET status = 'confirmed', confirmed_at = $2 WHERE channel_id = $1", [
        id,
        now().toISOString(),
      ]),
    );
    const n = notifier();
    n.safeModeReminder({ ...reminder, held_by: "admin_key", days: 1 }, organizationId);
    await n.drain();
    expect(batches).toHaveLength(1);
    const envelope = batches[0]?.[0] as MailEnvelope;
    const data = decodeQuotedPrintable(envelope.data);
    expect(data).toContain("Subject: [Airverse] Safe mode still on: Shop <!here> & co (production), day 1");
    expect(data).toContain("In safe mode since: 2026-12-09 10:00:00 UTC");
    expect(data).toContain("Reason: Rule blocks real users at checkout");
    expect(data).toContain("Lifted by: a member or an admin key of this Organization, or the Airverse operator");
    expect(data).toContain(`Open in the Console: ${CONSOLE}/apps/${appId}/policy`);
  });

  it("keeps the reason and the App name on one line of the mail", () => {
    const text = safeModeReminderMail({
      reminder: { ...reminder, reason: "a\r\nBcc: eve@x.io" },
      appName: "Shop\r\nX-Evil: 1",
      consoleUrl: CONSOLE,
    });
    expect(text.subject).not.toMatch(/[\r\n]/);
    expect(text.body.split("\n").some((line) => line.startsWith("Bcc:") || line.startsWith("X-Evil:"))).toBe(false);
  });
});
