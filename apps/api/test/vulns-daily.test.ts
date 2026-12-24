import { describe, expect, it } from "vitest";
import { importDaily } from "../src/vulns/daily.ts";
import { captureLogger } from "./helpers.ts";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const T0 = Date.parse("2026-12-24T09:00:00.000Z");

/** Runs the loop on a clock of its own for `hours`; returns when each import was tried, in hours since the start. */
async function run(
  hours: number,
  options: { last?: number | null; fail?: (attempt: number) => Error | null; lookFails?: number },
) {
  let clock = T0;
  let last: Date | null =
    options.last === undefined || options.last === null ? null : new Date(T0 + options.last * HOUR_MS);
  let lookFailures = options.lookFails ?? 0;
  const tried: number[] = [];
  const logger = captureLogger();
  await importDaily({
    logger,
    now: () => new Date(clock),
    lastImport: async () => {
      if (lookFailures-- > 0) throw new Error("no database");
      return last;
    },
    importOnce: async () => {
      tried.push((clock - T0) / HOUR_MS);
      const error = options.fail?.(tried.length) ?? null;
      if (error !== null) throw error;
      last = new Date(clock);
    },
    sleep: async (ms) => {
      expect(ms).toBeGreaterThan(0);
      clock += ms;
      return clock < T0 + hours * HOUR_MS;
    },
  });
  return { tried, lines: logger.lines };
}

describe("the daily import of the advisories", () => {
  it("imports at once when there is no list, then once a day", async () => {
    expect((await run(73, { last: null })).tried).toEqual([0, 24, 48, 72]);
  });

  it("does not import again at a restart: only when the list is a day old", async () => {
    expect((await run(30, { last: -5 })).tried).toEqual([19]);
    expect((await run(1, { last: -24 })).tried).toEqual([0]);
    expect((await run(1, { last: -400 })).tried).toEqual([0]);
  });

  it("imports when the last import lies in the future: a clock that was wrong does not stop it for years", async () => {
    expect((await run(1, { last: 5_000 })).tried).toEqual([0]);
  });

  it("tries again after a failure: soon at first, then every hour, and goes on daily after a success", async () => {
    const { tried, lines } = await run(30, {
      last: null,
      fail: (attempt) => (attempt < 6 ? new Error(`reason ${attempt}`) : null),
    });
    const minutes = tried.map((hour) => Math.round(hour * 60));
    expect(minutes).toEqual([0, 1, 6, 21, 81, 141, 141 + 24 * 60]);
    expect(lines.filter((line) => /failed/.test(line))).toHaveLength(5);
    expect(lines[0]).toMatch(/reason 1.*1 minute/);
    // The next failure starts from the beginning.
    const again = await run(26, {
      last: null,
      fail: (attempt) => (attempt === 1 || attempt === 3 ? new Error("x") : null),
    });
    expect(again.tried.map((hour) => Math.round(hour * 60))).toEqual([0, 1, 1 + DAY_MS / 60_000, 2 + DAY_MS / 60_000]);
  });

  it("survives a database that does not answer", async () => {
    const { tried, lines } = await run(1, { last: null, lookFails: 2 });
    expect(tried.map((hour) => Math.round(hour * 60))).toEqual([6]);
    expect(lines.filter((line) => /no database/.test(line))).toHaveLength(2);
  });
});
