import type { OwnedDb } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import type { Notifier } from "../notify/notifier.ts";
import {
  advisoriesLoadedAt,
  advisoriesOutdated,
  finishImport,
  holdImport,
  takeImport,
} from "../stores/advisory-imports.ts";
import { rematchAll } from "./match.ts";

// The API's half of an import of the advisories (slice 65, D-533). The import runs in a process of its own, without
// the mail settings and without the live feed; it only records that it finished. The API looks once a minute, takes
// the import for ten minutes at a time, compares every Organization's packages with it and alerts through its own
// channels. An API that ends in the middle leaves the import to the next one, at the latest when its ten minutes are
// over; what was written by then is not written again. An Organization that fails keeps nobody else waiting: it is
// remembered with the import and tried again every hour. The same job says once a day in the log that the list was never
// loaded or is old: nothing else tells the operator that Findings stay empty for that reason.

const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;

export const COMPARISON_DEFAULTS = {
  firstRunMs: 5_000,
  everyMs: MINUTE_MS,
  /** How long one hold lasts; it is renewed when half of it is over. */
  holdMs: 10 * MINUTE_MS,
  /** Organizations that failed are left alone for this long. */
  retryMs: 60 * MINUTE_MS,
  /** An installation that just started may still be loading its first list. */
  silentMs: 10 * MINUTE_MS,
} as const;

export interface ComparisonOptions {
  db: OwnedDb;
  notifier: Pick<Notifier, "incidentOpened">;
  now?: (() => Date) | undefined;
  logger?: Logger | undefined;
  firstRunMs?: number | undefined;
  everyMs?: number | undefined;
  setTimer?: ((fn: () => void, ms: number) => unknown) | undefined;
  clearTimer?: ((handle: unknown) => void) | undefined;
}

export interface ComparisonJob {
  /** Starts the timer; the returned function stops it, and a comparison in progress at its next Organization. */
  start(): () => void;
  /** One look: "none" when no import waits, or another API holds it. */
  runOnce(): Promise<"none" | "compared" | "failed">;
  flush(): Promise<void>;
}

const defaultSetTimer = (fn: () => void, ms: number): unknown => {
  const timer = setTimeout(fn, ms);
  timer.unref?.();
  return timer;
};
const defaultClearTimer = (handle: unknown): void => clearTimeout(handle as ReturnType<typeof setTimeout>);

export function createComparisonJob(options: ComparisonOptions): ComparisonJob {
  const { db, notifier } = options;
  const now = options.now ?? (() => new Date());
  const logger = redacting(options.logger ?? consoleLogger);
  const setTimer = options.setTimer ?? defaultSetTimer;
  const clearTimer = options.clearTimer ?? defaultClearTimer;
  const firstRunMs = options.firstRunMs ?? COMPARISON_DEFAULTS.firstRunMs;
  const everyMs = options.everyMs ?? COMPARISON_DEFAULTS.everyMs;
  const { holdMs, retryMs, silentMs } = COMPARISON_DEFAULTS;

  let stopped = false;
  let running: Promise<"none" | "compared" | "failed"> | undefined;
  let sayFrom = now().getTime() + silentMs;

  async function compare(): Promise<"none" | "compared" | "failed"> {
    const at = now().getTime();
    const held = await takeImport(db, new Date(at), new Date(at + holdMs));
    if (held === null) return "none";
    let lost = false;
    const result = await rematchAll({
      db,
      notifier,
      logger,
      now,
      only: held.only,
      goOn: async () => {
        if (stopped) return false;
        const time = now().getTime();
        if (held.heldUntil.getTime() - time > holdMs / 2) return true;
        lost = !(await holdImport(db, held, new Date(time + holdMs)));
        return !lost;
      },
    });
    if (result.finished) {
      const time = now();
      await finishImport(db, held, time, result.failed, new Date(time.getTime() + retryMs));
      return result.failed.length === 0 ? "compared" : "failed";
    }
    // Stopped: the next API takes it at once.
    if (!lost) await holdImport(db, held, null);
    return "failed";
  }

  async function sayAge(): Promise<void> {
    const time = now().getTime();
    if (time < sayFrom) return;
    const loadedAt = await db.tx("none", advisoriesLoadedAt);
    if (!advisoriesOutdated(loadedAt, new Date(time))) return;
    sayFrom = time + DAY_MS;
    const days = loadedAt === null ? 0 : Math.floor((time - loadedAt.getTime()) / DAY_MS);
    let said = `the advisories were loaded ${days} days ago: newer vulnerabilities are not found`;
    if (loadedAt === null) {
      said = "the advisories were never loaded: no package is compared with known vulnerabilities";
    } else if (days < 0) {
      said = "the advisories were loaded at a time in the future: a clock is or was wrong";
    }
    logger.warn(`${said} (OPERATION.md, Advisories)`);
  }

  function runOnce(): Promise<"none" | "compared" | "failed"> {
    running ??= (async () => {
      try {
        const result = await compare();
        await sayAge();
        return result;
      } catch (error) {
        logger.warn(`exposure comparison error ${(error as Error)?.name ?? "Error"}`);
        return "failed" as const;
      }
    })().finally(() => {
      running = undefined;
    });
    return running;
  }

  return {
    start() {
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
