import type { Environment, SafeModeHolder, SafeModeReminderAlert } from "@antireverse/protocol";
import { signWebhookBody } from "@antireverse/protocol/server";
import type { OwnedDb } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import { type AlertFetch, type Notifier, pinnedFetch } from "../notify/notifier.ts";
import { checkDestination, defaultResolve, type Resolve, resolveWithin } from "../notify/ssrf.ts";
import type { OpsWebhook } from "../slo/settings.ts";
import { globalSafeMode } from "../stores/safe-mode.ts";

// The safe-mode reminder (slice 18i, step C; D-200). Safe mode holds until a person lifts it; once it has held 24
// hours a reminder goes out, then one each further day while it holds — global safe mode and each App Environment's
// App safe mode alike. A job beside the retention job: it runs every hour and sends a reminder for each safe mode that
// crossed a whole day of age since its last reminder, so a run late or missed sends one reminder, not one per day missed.
// The day last reminded of is stored per period (`safe_mode_reminders`, review L2), claimed before the reminder is
// handed on: a restart across a day's boundary still sends that day's, and none is sent twice (a crash between the
// claim and the hand-on loses that one reminder; the next day's still goes).

const DAY_MS = 86_400_000;

export const REMINDER_DEFAULTS = Object.freeze({
  /** Between runs: an hour, so a reminder goes out within the hour after each whole day. */
  everyMs: 3_600_000,
  /** The first run after the start. */
  firstRunMs: 60_000,
});

/** One reminder: which safe mode, since when, why, and how many whole days it has held. */
export type SafeModeReminder =
  | { scope: "global"; since: string; days: number; reason: string }
  | {
      scope: "app";
      since: string;
      days: number;
      reason: string;
      organization_id: string;
      app_id: string;
      environment: Environment;
      /** Who can lift it (D-210). */
      held_by: SafeModeHolder;
    };

/** Whole days held at `at`, when that is at least one and more than `reminded` (the day last reminded of); else null. */
export function dueDays(sinceMs: number, reminded: number, atMs: number): number | null {
  const days = Math.floor((atMs - sinceMs) / DAY_MS);
  return days >= 1 && days > reminded ? days : null;
}

export interface SafeModeReminders {
  /** Schedules the runs; returns `stop` (a run in progress finishes; see `flush`). */
  start(): () => void;
  /** One run now: the reminders it sent. Never rejects (a database error is logged and sends nothing). */
  runOnce(): Promise<SafeModeReminder[]>;
  flush(): Promise<void>;
}

interface AppRow {
  organization_id: string;
  app_id: string;
  environment: Environment;
  since: Date;
  reason: string;
  held_by: SafeModeHolder;
}

export function createSafeModeReminders(options: {
  /** The owner's database: the open App safe modes of every Organization are read past row-level security. */
  db: OwnedDb;
  remind: (reminder: SafeModeReminder) => void;
  now?: (() => Date) | undefined;
  logger?: Logger | undefined;
  everyMs?: number | undefined;
  firstRunMs?: number | undefined;
  setTimer?: ((fn: () => void, ms: number) => unknown) | undefined;
  clearTimer?: ((handle: unknown) => void) | undefined;
}): SafeModeReminders {
  const { db, remind } = options;
  const now = options.now ?? (() => new Date());
  const logger = redacting(options.logger ?? consoleLogger);
  const everyMs = options.everyMs ?? REMINDER_DEFAULTS.everyMs;
  const firstRunMs = options.firstRunMs ?? REMINDER_DEFAULTS.firstRunMs;
  const setTimer =
    options.setTimer ??
    ((fn: () => void, ms: number): unknown => {
      const timer = setTimeout(fn, ms);
      timer.unref?.();
      return timer;
    });
  const clearTimer = options.clearTimer ?? ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  let running: Promise<SafeModeReminder[]> | undefined;

  async function run(): Promise<SafeModeReminder[]> {
    const at = now().getTime();
    let sent: SafeModeReminder[];
    try {
      sent = await db.owner(async (q) => {
        const global = await globalSafeMode(q, null);
        const { rows: apps } = await q.query<AppRow>(
          `SELECT organization_id, app_id, environment, since, reason, held_by FROM safe_modes WHERE lifted_at IS NULL
           ORDER BY since, organization_id, app_id, environment`,
        );
        const open: { period: string; sinceMs: number; reminder: (days: number) => SafeModeReminder }[] = [];
        if (global !== null) {
          const sinceMs = Date.parse(global.since);
          open.push({
            period: `global/${sinceMs}`,
            sinceMs,
            reminder: (days) => ({ scope: "global", since: global.since, days, reason: global.reason }),
          });
        }
        for (const row of apps) {
          const sinceMs = row.since.getTime();
          open.push({
            period: `app/${row.organization_id}/${row.app_id}/${row.environment}/${sinceMs}`,
            sinceMs,
            reminder: (days) => ({
              scope: "app",
              since: row.since.toISOString(),
              days,
              reason: row.reason,
              organization_id: row.organization_id,
              app_id: row.app_id,
              environment: row.environment,
              held_by: row.held_by,
            }),
          });
        }
        const periods = open.map((entry) => entry.period);
        // Periods no longer open are forgotten.
        await q.query("DELETE FROM safe_mode_reminders WHERE NOT (period = ANY($1::text[]))", [periods]);
        const { rows: stored } = await q.query<{ period: string; days: number }>(
          "SELECT period, days FROM safe_mode_reminders WHERE period = ANY($1::text[])",
          [periods],
        );
        const reminded = new Map(stored.map((row) => [row.period, row.days]));
        const due: SafeModeReminder[] = [];
        for (const entry of open) {
          const days = dueDays(entry.sinceMs, reminded.get(entry.period) ?? 0, at);
          if (days === null) continue;
          // Claimed: of two processes, only the one whose update raised the day sends it.
          const { rows: claimed } = await q.query(
            `INSERT INTO safe_mode_reminders (period, days) VALUES ($1, $2)
             ON CONFLICT (period) DO UPDATE SET days = EXCLUDED.days WHERE safe_mode_reminders.days < EXCLUDED.days
             RETURNING 1`,
            [entry.period, days],
          );
          if (claimed.length > 0) due.push(entry.reminder(days));
        }
        return due;
      });
    } catch (error) {
      logger.warn(`safe mode reminder error ${(error as Error)?.name ?? "Error"}`);
      return [];
    }
    for (const reminder of sent) remind(reminder);
    return sent;
  }

  function runOnce(): Promise<SafeModeReminder[]> {
    running ??= run().finally(() => {
      running = undefined;
    });
    return running;
  }

  return {
    start() {
      let stopped = false;
      let handle: unknown;
      const schedule = (ms: number) => {
        if (stopped) return;
        handle = setTimer(() => {
          if (stopped) return;
          void runOnce().finally(() => schedule(everyMs));
        }, ms);
      };
      schedule(firstRunMs);
      return () => {
        stopped = true;
        clearTimer(handle);
      };
    },
    runOnce,
    async flush() {
      while (running !== undefined) await running.catch(() => {});
    },
  };
}

const ATTEMPTS = 3;
const TIMEOUT_MS = 5_000;
const BACKOFF_MS = 1_000;
const USER_AGENT = "Airverse-Ops/1";

/**
 * Where a reminder goes: always a log line. Global safe mode's also to the operator webhook when one is set, through
 * the alert sender's pinned transport, signed like the SLO and spend alerts, three attempts; never to a tenant's
 * channels. An App Environment's (D-211, the owner) to its Organization's alert channels through the notifier, as a
 * `safe_mode.reminder` alert, and also to the operator webhook when the operator holds it.
 */
export function createReminderDelivery(options: {
  webhook?: OpsWebhook | null | undefined;
  logger?: Logger | undefined;
  now?: (() => Date) | undefined;
  fetch?: AlertFetch | undefined;
  resolve?: Resolve | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
  /** The Organizations' alert channels (D-211). */
  notifier?: Pick<Notifier, "safeModeReminder"> | undefined;
}): { remind(reminder: SafeModeReminder): void; flush(): Promise<void> } {
  const logger = redacting(options.logger ?? consoleLogger);
  const now = options.now ?? (() => new Date());
  const fetch = options.fetch ?? pinnedFetch;
  const resolve = options.resolve ?? defaultResolve;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const webhook = options.webhook ?? null;
  const sending = new Set<Promise<void>>();

  async function post(reminder: SafeModeReminder, hook: OpsWebhook): Promise<void> {
    const body = JSON.stringify(
      reminder.scope === "global"
        ? {
            type: "platform.safe_mode.reminder",
            since: reminder.since,
            days: reminder.days,
            reason: reminder.reason,
            at: now().toISOString(),
          }
        : {
            type: "app.safe_mode.reminder",
            organization_id: reminder.organization_id,
            app_id: reminder.app_id,
            environment: reminder.environment,
            since: reminder.since,
            days: reminder.days,
            reason: reminder.reason,
            held_by: reminder.held_by,
            at: now().toISOString(),
          },
    );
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
          `safe mode reminder webhook days=${reminder.days} attempt=${attempt} outcome=delivered status=${status}`,
        );
        return;
      }
      if (attempt < ATTEMPTS) await sleep(BACKOFF_MS * 2 ** (attempt - 1));
    }
    logger.warn(
      `safe mode reminder webhook days=${reminder.days} attempt=${attempt} outcome=failed status=${status ?? "none"}`,
    );
  }

  return {
    remind(reminder) {
      const where = reminder.scope === "app" ? ` app=${reminder.app_id} environment=${reminder.environment}` : "";
      logger.warn(`safe mode reminder scope=${reminder.scope} days=${reminder.days} since=${reminder.since}${where}`);
      if (reminder.scope === "app") {
        const alert: SafeModeReminderAlert = {
          app_id: reminder.app_id,
          environment: reminder.environment,
          since: reminder.since,
          days: reminder.days,
          reason: reminder.reason,
          held_by: reminder.held_by,
        };
        options.notifier?.safeModeReminder(alert, reminder.organization_id);
      }
      if (webhook === null || (reminder.scope === "app" && reminder.held_by !== "operator")) return;
      const sent = post(reminder, webhook).catch(() => {});
      sending.add(sent);
      void sent.finally(() => sending.delete(sent));
    },
    async flush() {
      await Promise.all([...sending]);
    },
  };
}
