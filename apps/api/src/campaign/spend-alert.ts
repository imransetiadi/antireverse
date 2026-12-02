// The operator's alert on model spending (slice 15b, step C; ticket §7): when the month's charged total reaches 50,
// 80 and 100 per cent of the month's cap — each level once a month, which the ledger decides. Always a log line (no
// tenant data: a level, the month, two amounts); and, where the operator webhook is set, a POST there through the
// alert sender's pinned transport, signed like the SLO alerts, three attempts. A webhook that fails changes nothing
// of the ledger: the alert is in the log.
import { formatUsdCents } from "@antireverse/protocol";
import { signWebhookBody } from "@antireverse/protocol/server";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import { type AlertFetch, pinnedFetch } from "../notify/notifier.ts";
import { checkDestination, defaultResolve, type Resolve, resolveWithin } from "../notify/ssrf.ts";
import type { OpsWebhook } from "../slo/settings.ts";
import type { SpendAlert } from "./spend.ts";

const ATTEMPTS = 3;
const TIMEOUT_MS = 5_000;
const BACKOFF_MS = 1_000;
const USER_AGENT = "Airverse-Ops/1";

export interface SpendAlerter {
  alert(alert: SpendAlert): void;
  /** Waits for posts in flight (on close, and in tests). */
  flush(): Promise<void>;
}

export function createSpendAlerter(options: {
  webhook?: OpsWebhook | null | undefined;
  logger?: Logger | undefined;
  now?: (() => Date) | undefined;
  fetch?: AlertFetch | undefined;
  resolve?: Resolve | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
}): SpendAlerter {
  const logger = redacting(options.logger ?? consoleLogger);
  const now = options.now ?? (() => new Date());
  const fetch = options.fetch ?? pinnedFetch;
  const resolve = options.resolve ?? defaultResolve;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const webhook = options.webhook ?? null;
  const sending = new Set<Promise<void>>();

  async function post(alert: SpendAlert, hook: OpsWebhook): Promise<void> {
    const body = JSON.stringify({
      type: "prove.model_spend",
      level: alert.level,
      month: alert.month,
      month_micro_usd: alert.monthMicro,
      month_cap_micro_usd: alert.capMicro,
      at: now().toISOString(),
    });
    let status: number | null = null;
    let attempt = 0;
    while (attempt < ATTEMPTS) {
      attempt++;
      const signal = AbortSignal.timeout(TIMEOUT_MS);
      status = null;
      try {
        const check = await checkDestination(hook.url, { resolve: resolveWithin(resolve, signal), allowPrivate: true });
        if (check.ok) {
          const headers: Record<string, string> = { "content-type": "application/json", "user-agent": USER_AGENT };
          if (hook.secret !== null) {
            const t = Math.floor(now().getTime() / 1_000);
            headers["ar-signature"] = `t=${t},v1=${signWebhookBody(hook.secret, t, body)}`;
          }
          const response = await fetch(hook.url, { method: "POST", headers, body, redirect: "manual", signal }, check);
          await response.body?.cancel().catch(() => {});
          status = response.status;
        }
      } catch {
        status = null;
      }
      if (status !== null && status >= 200 && status < 300) {
        logger.info(
          `campaign model spend webhook level=${alert.level} attempt=${attempt} outcome=delivered status=${status}`,
        );
        return;
      }
      if (attempt < ATTEMPTS) await sleep(BACKOFF_MS * 2 ** (attempt - 1));
    }
    logger.warn(
      `campaign model spend webhook level=${alert.level} attempt=${attempt} outcome=failed status=${status ?? "none"}`,
    );
  }

  return {
    alert(alert) {
      logger.warn(
        `campaign model spend alert level=${alert.level} month=${alert.month} spent_usd=${formatUsdCents(alert.monthMicro)} cap_usd=${formatUsdCents(alert.capMicro)}`,
      );
      if (webhook === null) return;
      const sent = post(alert, webhook).catch(() => {});
      sending.add(sent);
      void sent.finally(() => sending.delete(sent));
    },
    async flush() {
      await Promise.all([...sending]);
    },
  };
}
