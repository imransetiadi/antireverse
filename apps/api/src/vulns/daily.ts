import type { Logger } from "../log.ts";

// `vulns:sync --daily` (slice 65, D-532): the import as a service of its own beside a hosted API. It imports when the
// list is a day old, whoever imported it last, so a restart does not download 226 MB again.

const MINUTE_MS = 60_000;
const DAY_MS = 24 * 60 * MINUTE_MS;
/** After the first, second, third and every later failure in a row. */
const RETRY_MINUTES = [1, 5, 15, 60] as const;

export interface DailyOptions {
  /** When the list was last imported; null when it never was. */
  lastImport: () => Promise<Date | null>;
  importOnce: () => Promise<void>;
  logger: Logger;
  now?: (() => Date) | undefined;
  /** Waits, and says whether to go on. */
  sleep?: ((ms: number) => Promise<boolean>) | undefined;
  /** What the log says of an error. */
  reason?: ((error: unknown) => string) | undefined;
}

export async function importDaily(options: DailyOptions): Promise<void> {
  const now = options.now ?? (() => new Date());
  const sleep = options.sleep ?? ((ms) => new Promise<boolean>((resolve) => setTimeout(resolve, ms, true)));
  const reason = options.reason ?? ((error) => (error instanceof Error ? error.message : "error"));
  let failures = 0;
  for (;;) {
    let wait: number;
    try {
      const last = await options.lastImport();
      const age = last === null ? DAY_MS : now().getTime() - last.getTime();
      if (age >= DAY_MS || age < 0) {
        await options.importOnce();
        wait = DAY_MS;
      } else {
        wait = DAY_MS - age;
      }
      failures = 0;
    } catch (error) {
      const minutes = RETRY_MINUTES[Math.min(failures, RETRY_MINUTES.length - 1)] as number;
      failures++;
      wait = minutes * MINUTE_MS;
      options.logger.warn(
        `vulns:sync failed: ${reason(error)}; next try in ${minutes} ${minutes === 1 ? "minute" : "minutes"}`,
      );
    }
    if (!(await sleep(wait))) return;
  }
}
