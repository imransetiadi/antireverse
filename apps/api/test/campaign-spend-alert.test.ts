import { verifyWebhookSignature } from "@antireverse/protocol/server";
import { describe, expect, it } from "vitest";
import { createSpendAlerter } from "../src/campaign/spend-alert.ts";
import type { AlertFetch } from "../src/notify/notifier.ts";

// Slice 15b, step C: the operator hears when the month's model spending reaches 50, 80 and 100 per cent of its cap —
// in the log, and at the operator webhook when one is set (signed like the SLO alerts, three attempts).

const NOW = Date.parse("2026-12-15T10:00:00.000Z");
const ALERT = { level: 80 as const, month: "2026-12", monthMicro: 36_000_001, capMicro: 45_000_000 };

function alerter(webhook: { url: string; secret: string | null } | null, statuses: (number | "throw")[] = [200]) {
  const lines: string[] = [];
  const posts: { url: string; body: string; headers: Record<string, string> }[] = [];
  const fetch: AlertFetch = async (url, init) => {
    posts.push({ url, body: String(init.body), headers: init.headers as Record<string, string> });
    const status = statuses[Math.min(posts.length - 1, statuses.length - 1)];
    if (status === "throw") throw new Error("connection refused");
    return { status: status as number, body: null };
  };
  const made = createSpendAlerter({
    webhook,
    logger: { info: (line) => void lines.push(line), warn: (line) => void lines.push(line) },
    now: () => new Date(NOW),
    fetch,
    resolve: async () => [{ address: "10.0.0.7", family: 4 }],
    sleep: async () => {},
  });
  return { ...made, lines, posts };
}

describe("the spend alert", () => {
  it("is logged with the figures to the cent, rounded up — whether or not a webhook is set", async () => {
    const a = alerter(null);
    a.alert(ALERT);
    await a.flush();
    expect(a.lines).toEqual(["campaign model spend alert level=80 month=2026-12 spent_usd=36.01 cap_usd=45.00"]);
    expect(a.posts).toEqual([]);
  });

  it("is posted to the operator webhook, signed, with integers of micro-dollars", async () => {
    const a = alerter({ url: "https://ops.example.test/hook", secret: "s".repeat(32) });
    a.alert(ALERT);
    await a.flush();
    expect(a.posts).toHaveLength(1);
    const post = a.posts[0] as (typeof a.posts)[number];
    expect(JSON.parse(post.body)).toEqual({
      type: "prove.model_spend",
      level: 80,
      month: "2026-12",
      month_micro_usd: 36_000_001,
      month_cap_micro_usd: 45_000_000,
      at: new Date(NOW).toISOString(),
    });
    expect(
      verifyWebhookSignature(
        "s".repeat(32),
        post.headers["ar-signature"] as string,
        post.body,
        Math.floor(NOW / 1_000),
      ),
    ).toBe(true);
    expect(a.lines.at(-1)).toBe("campaign model spend webhook level=80 attempt=1 outcome=delivered status=200");
  });

  it("is tried three times, then given up — and a failing webhook never throws into the ledger", async () => {
    const a = alerter({ url: "https://ops.example.test/hook", secret: null }, [500, "throw", 503]);
    expect(() => a.alert(ALERT)).not.toThrow();
    await a.flush();
    expect(a.posts).toHaveLength(3);
    expect(a.posts[0]?.headers["ar-signature"]).toBeUndefined();
    expect(a.lines.at(-1)).toBe("campaign model spend webhook level=80 attempt=3 outcome=failed status=503");
    const later = alerter({ url: "https://ops.example.test/hook", secret: null }, [500, 204]);
    later.alert({ ...ALERT, level: 100 });
    await later.flush();
    expect(later.posts).toHaveLength(2);
    expect(later.lines.at(-1)).toBe("campaign model spend webhook level=100 attempt=2 outcome=delivered status=204");
  });
});
