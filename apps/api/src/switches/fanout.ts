import type { AuditAction } from "@antireverse/protocol";
import { audit, operatorActor } from "../audit.ts";
import type { Db, Queryable } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";

// The fan-out of a global switch to the Organizations' chains (slice 18i, step C; D-205; migration 0049). The switch
// commits first — its state, its operator-chain entry and one `ops_fanout` row naming the affected Organizations — and
// takes effect at once. Then this writes one entry in each affected Organization's chain, in batches: each entry in
// that Organization's own transaction, together with marking its target done, so a run cut anywhere (a crash, a
// restart) is completed by the next run without an entry written twice. The routes `kick` it after the switch;
// `startApi` kicks it at start (a fan-out left pending by the last process); a run that fails is tried again later.
// One run at a time in this process; the order is the switches' order, so an Organization's chain has a throw's entry
// before the following lift's. A target whose entry fails is skipped, logged and counted (review L4), with the later
// targets of its Organization in that run (its chain keeps the switches' order); the others go on, and the next run
// tries it again. `stop` (on close, review L3) ends a run between targets and batches: what is left stays pending for
// the next start.

export const FANOUT_DEFAULTS = Object.freeze({
  /** Organizations per batch: each batch reads its targets once, then writes one transaction per Organization. */
  batch: 100,
  /** After a failed run, the wait before the next try. */
  retryMs: 60_000,
});

export interface FanoutResult {
  /** Entries written by this run. */
  written: number;
  /** Targets whose entry failed in this run (skipped; tried again by the next run). */
  failed: number;
  /** Batches read. */
  batches: number;
  /** True when no fan-out was left pending. */
  complete: boolean;
}

export interface OpsFanout {
  /** Starts a run in the background, or one more after the run in progress. Never throws. */
  kick(): void;
  /**
   * One run now (after the one in progress): until nothing is pending, or `maxBatches` batches (a test's cut).
   * Rejects on a database error; what was written stays written.
   */
  run(options?: { maxBatches?: number }): Promise<FanoutResult>;
  /** Resolves when no run is in progress or asked for (on close, and in tests). Cancels a scheduled retry. */
  flush(): Promise<void>;
  /** Fan-outs not complete (`/ops`). */
  pending(): Promise<number>;
  /** On close: the run in progress ends at the next target, and no further run starts. */
  stop(): void;
}

interface TargetRow {
  fanout_id: string;
  org_id: string;
  action: AuditAction;
  at: Date;
  reason: string;
  summary: string;
  request_id: string;
}

/** How many fan-outs are not complete. Any transaction. */
export async function pendingFanouts(q: Queryable): Promise<number> {
  const { rows } = await q.query<{ n: number }>("SELECT ops_fanout_pending() AS n");
  return Number(rows[0]?.n ?? 0);
}

/** Targets of pending fan-outs that failed at least once (review L4). Any transaction. */
export async function failedFanoutTargets(q: Queryable): Promise<number> {
  const { rows } = await q.query<{ n: number }>("SELECT ops_fanout_failures() AS n");
  return Number(rows[0]?.n ?? 0);
}

/**
 * Adds a fan-out in the switch's transaction: every Organization but the system ones is to get one entry `action`,
 * actor the operator, with the reason and the switch's request id.
 */
export async function addFanout(
  q: Queryable,
  fanout: { action: AuditAction; at: Date; reason: string; summary: string; requestId: string },
): Promise<void> {
  await q.query("SELECT ops_fanout_add($1, $2, $3, $4, $5)", [
    fanout.action,
    fanout.at,
    fanout.reason,
    fanout.summary,
    fanout.requestId,
  ]);
}

export function createOpsFanout(options: {
  db: Db;
  now?: (() => Date) | undefined;
  logger?: Logger | undefined;
  batch?: number | undefined;
  retryMs?: number | undefined;
  /** Default: `setTimeout`, unref'd. */
  setTimer?: ((fn: () => void, ms: number) => unknown) | undefined;
  clearTimer?: ((handle: unknown) => void) | undefined;
}): OpsFanout {
  const { db } = options;
  const now = options.now ?? (() => new Date());
  const logger = redacting(options.logger ?? consoleLogger);
  const batch = Math.max(1, Math.floor(options.batch ?? FANOUT_DEFAULTS.batch));
  const retryMs = options.retryMs ?? FANOUT_DEFAULTS.retryMs;
  const setTimer =
    options.setTimer ??
    ((fn: () => void, ms: number): unknown => {
      const timer = setTimeout(fn, ms);
      timer.unref?.();
      return timer;
    });
  const clearTimer = options.clearTimer ?? ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));

  let chain: Promise<unknown> = Promise.resolve();
  let inFlight = 0;
  let retry: unknown;
  let stopped = false;

  /** One target, in its Organization's transaction: true when its entry was written by this call. */
  const writeTarget = (target: TargetRow) =>
    db.tx({ organizationId: target.org_id }, async (q) => {
      const claimed = await q.query<{ claimed: boolean }>("SELECT ops_fanout_claim($1::bigint, $2, $3) AS claimed", [
        target.fanout_id,
        target.org_id,
        now(),
      ]);
      if (claimed.rows[0]?.claimed !== true) return false;
      await audit(q, operatorActor(target.org_id, target.request_id, target.reason), {
        action: target.action,
        target: { kind: "organization", id: target.org_id },
        summary: target.summary,
        at: target.at,
      });
      return true;
    });

  async function runOnce(maxBatches: number): Promise<FanoutResult> {
    const result: FanoutResult = { written: 0, failed: 0, batches: 0, complete: false };
    /** Organizations skipped in this run: their later targets wait too. */
    const skipped = new Set<string>();
    /** Where the next page starts: after the last target seen (a skipped one is not seen again in this run). */
    let after = null as { fanout: string; org: string } | null;
    while (result.batches < maxBatches && !stopped) {
      const { rows }: { rows: TargetRow[] } = await db.tx("none", (q) =>
        q.query<TargetRow>(
          `SELECT fanout_id::text AS fanout_id, org_id, action, at, reason, summary, request_id::text AS request_id
           FROM ops_fanout_next($1, $2::bigint, $3)`,
          [batch, after?.fanout ?? null, after?.org ?? null],
        ),
      );
      result.batches++;
      for (const target of rows) {
        if (stopped) break;
        after = { fanout: target.fanout_id, org: target.org_id };
        if (skipped.has(target.org_id)) continue;
        try {
          if (await writeTarget(target)) result.written++;
        } catch (error) {
          skipped.add(target.org_id);
          result.failed++;
          logger.warn(
            `ops fanout target failed organization=${target.org_id} fanout=${target.fanout_id} ${(error as Error)?.name ?? "Error"}`,
          );
          await db.tx("none", (q) =>
            q.query("SELECT ops_fanout_failed($1::bigint, $2)", [target.fanout_id, target.org_id]),
          );
        }
      }
      if (rows.length < batch) break;
    }
    await db.tx("none", (q) => q.query("SELECT ops_fanout_complete($1)", [now()]));
    result.complete = (await db.tx("none", pendingFanouts)) === 0;
    return result;
  }

  function enqueue(maxBatches: number): Promise<FanoutResult> {
    inFlight++;
    const run = chain.then(() => runOnce(maxBatches));
    chain = run.catch(() => {}).finally(() => inFlight--);
    return run;
  }

  const fanout: OpsFanout = {
    kick() {
      if (stopped) return;
      if (retry !== undefined) {
        clearTimer(retry);
        retry = undefined;
      }
      enqueue(Number.POSITIVE_INFINITY).then(
        (result) => {
          if (result.written > 0 || result.failed > 0) {
            logger.info(`ops fanout written=${result.written} failed=${result.failed} complete=${result.complete}`);
          }
          // A target skipped: tried again later, as a failed run.
          if (result.failed > 0 && !stopped) {
            retry = setTimer(() => {
              retry = undefined;
              fanout.kick();
            }, retryMs);
          }
        },
        (error: unknown) => {
          logger.warn(`ops fanout error ${(error as Error)?.name ?? "Error"}: retried in ${retryMs} ms`);
          if (stopped) return;
          retry = setTimer(() => {
            retry = undefined;
            fanout.kick();
          }, retryMs);
        },
      );
    },
    run(runOptions = {}) {
      return enqueue(runOptions.maxBatches ?? Number.POSITIVE_INFINITY);
    },
    async flush() {
      while (inFlight > 0) await chain;
      if (retry !== undefined) {
        clearTimer(retry);
        retry = undefined;
      }
    },
    pending: () => db.tx("none", pendingFanouts),
    stop() {
      stopped = true;
      if (retry !== undefined) {
        clearTimer(retry);
        retry = undefined;
      }
    },
  };
  return fanout;
}
