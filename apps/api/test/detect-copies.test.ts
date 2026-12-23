import { describe, expect, it } from "vitest";
import { type CopyRoute, createCopyCounts, type HeardCopy, type Tally } from "../src/detect/copies.ts";

// Slice 41, D-295: when copies of signed requests are told, and how many Detections that takes. Through ingest and the
// database in `replayed-request.test.ts`.

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const MINUTE = 60_000;
const ORDERS: CopyRoute = { appId: "app_1", environment: "production", route: "POST /api/orders" };

function counts(bounds = { inAll: 10_000, perOrganization: 1_000 }) {
  const clock = { ms: T0 };
  const told: { of: CopyRoute; at: number; due: number; tallies: readonly Tally[] }[] = [];
  /** What becomes of the next writes: true when there is nothing here. */
  const written: boolean[] = [];
  const copies = createCopyCounts({
    now: () => new Date(clock.ms),
    bounds,
    tell: async (_organization, of, tallies, at, due) => {
      told.push({ of, tallies, at: at.getTime() - T0, due: due - T0 });
      return written.shift() ?? true;
    },
  });
  const heard = (network: number, over: Partial<HeardCopy> = {}, of = ORDERS, organizationId = "org_1") =>
    copies.heard(
      organizationId,
      of,
      { ipPrefix: `10.${network}.0/24`, client: null, ts: clock.ms, receivedAt: clock.ms, alone: false, ...over },
      new Date(clock.ms),
    );
  return {
    clock,
    told,
    written,
    copies,
    heard,
    sums: () => told.map(({ tallies }) => tallies.map(({ count }) => count)),
  };
}

describe("copies of signed requests", () => {
  it("are told at once, and what comes in the minute afterwards when it is over, though nobody comes any more", () => {
    const { clock, told, copies, heard } = counts();
    for (let i = 0; i < 500; i++) {
      expect(heard(1, { alone: i > 0 })).toBe(i > 0);
      clock.ms += 100;
    }
    expect(told).toMatchObject([{ at: 100, due: 100, tallies: [{ ipPrefix: "10.1.0/24", count: 2 }] }]);
    copies.tellDue();
    expect(told).toHaveLength(1);
    clock.ms = T0 + 100 + MINUTE + 4_000;
    copies.tellDue();
    copies.tellDue();
    // Late by the four seconds, not by the minute.
    expect(told.slice(1)).toEqual([
      {
        of: ORDERS,
        at: MINUTE + 4_100,
        due: MINUTE + 100,
        tallies: [
          {
            ipPrefix: "10.1.0/24",
            count: 498,
            from: T0 + 200,
            to: T0 + 49_900,
            lastAt: T0 + 49_900,
            reachedFrom: T0 + 49_900,
          },
        ],
      },
    ]);
    clock.ms += MINUTE;
    copies.tellDue();
    expect(told).toHaveLength(2);
  });

  it("of a client: the third within an hour on one route, and each that follows within five minutes", () => {
    const { clock, heard } = counts();
    const after = (minutes: number, network = 1, of = ORDERS) => {
      clock.ms += minutes * MINUTE;
      return heard(network, {}, of);
    };
    expect([after(0), after(31), after(31), after(1, 2), after(0, 1, { ...ORDERS, route: "GET /api/orders" })]).toEqual(
      [false, false, false, false, false],
    );
    expect([after(1), after(4), after(4)]).toEqual([true, true, true]);
    // Then it begins anew.
    expect([after(6), after(1), after(1)]).toEqual([false, false, true]);
  });

  it("say from when on a client last reached the threshold by itself, and not only went on", () => {
    const { clock, told, copies, heard } = counts();
    const at: number[] = [];
    for (let i = 0; i < 7; i++) {
      clock.ms += MINUTE;
      at.push(clock.ms);
      heard(1);
      copies.tellDue();
    }
    // The first three, and the three after those.
    expect(told.map(({ tallies: [tally] }) => [tally?.count, tally?.lastAt, tally?.reachedFrom])).toEqual([
      [3, at[2], at[0]],
      [1, at[3], null],
      [1, at[4], null],
      [1, at[5], at[3]],
      [1, at[6], null],
    ]);
  });

  it("are not counted from a time that is still to come: the clock was set back", () => {
    const { clock, heard } = counts();
    heard(1);
    heard(1);
    clock.ms -= 24 * 60 * MINUTE;
    expect([heard(1), heard(1), heard(1)]).toEqual([false, false, true]);
  });

  it("are told with the next ones when they could not be written, for a while", async () => {
    const { clock, told, written, copies, heard, sums } = counts();
    written.push(true, false, false);
    const minute = async () => {
      await Promise.resolve();
      clock.ms += MINUTE;
      copies.tellDue();
    };
    for (let i = 0; i < 5; i++) heard(1, { alone: true });
    await minute();
    heard(2, { alone: true });
    await minute();
    await minute();
    await minute();
    expect(sums()).toEqual([[1], [4], [4, 1], [4, 1]]);
    // An App that was deleted: it cannot be written ever.
    written.push(...Array(100).fill(false));
    heard(1, { alone: true });
    for (let i = 0; i < 20; i++) await minute();
    expect(told).toHaveLength(4 + 4);
    expect(copies.size()).toBeLessThanOrEqual(2);
  });

  it("name the network that sent the most, though a hundred others came first", () => {
    const { clock, told, copies, heard } = counts();
    for (let network = 0; network <= 150; network++) heard(network, { alone: true });
    for (let i = 0; i < 1_000; i++) heard(999, { alone: true });
    clock.ms += MINUTE;
    copies.tellDue();
    expect(told[1]?.tallies[0]).toMatchObject({ ipPrefix: "10.999.0/24", count: 1_000 });
    expect(told[1]?.tallies.reduce((sum, { count }) => sum + count, 0)).toBe(1_150);
  });

  it("of one network are those of several clients", () => {
    const { heard } = counts();
    expect(["a", "a", "b", "b", "a"].map((client) => heard(1, { client }))).toEqual([false, false, false, false, true]);
  });

  it("of thousands of clients take a dozen Detections a minute, and none is lost", () => {
    const { clock, told, copies, heard, sums } = counts();
    const CLIENTS = 3_000;
    for (let round = 0; round < 6; round++) {
      for (let client = 0; client < CLIENTS; client++) {
        clock.ms += 10_000 / CLIENTS;
        heard(client, { alone: true });
      }
      heard(7, { alone: true });
      copies.tellDue();
    }
    clock.ms += MINUTE;
    copies.tellDue();
    expect(told).toHaveLength(2);
    const [first, second] = sums();
    expect(first).toEqual([1]);
    expect(second).toHaveLength(11);
    expect(second?.[0]).toBeGreaterThan(6);
    expect(told[1]?.tallies.map(({ ipPrefix }) => ipPrefix === null)).toEqual([...Array(10).fill(false), true]);
    expect(second?.reduce((sum, count) => sum + count, 0)).toBe(6 * CLIENTS + 6 - 1);
  });

  it("keeps routes and Organizations apart, stays within its bounds, and tells what it holds before it stops", () => {
    const { clock, told, copies, heard } = counts({ inAll: 30, perOrganization: 20 });
    for (let n = 0; n < 200; n++) heard(n, {}, { ...ORDERS, route: `GET /${n}` }, `org_${n % 3}`);
    expect(copies.size()).toBeLessThanOrEqual(60);
    copies.clear();
    expect(copies.size()).toBe(0);
    for (const organizationId of ["org_1", "org_2"]) {
      for (let i = 0; i < 2; i++) heard(1, { alone: true }, ORDERS, organizationId);
    }
    expect(told).toHaveLength(2);
    copies.forget("org_2");
    copies.tellAll();
    expect(told).toHaveLength(3);
    // The clock of the system was set back by a day.
    heard(1, { alone: true });
    clock.ms -= 24 * 60 * MINUTE;
    copies.tellDue();
    expect(told).toHaveLength(4);
  });

  it("forgets a route that has rested and holds nothing", () => {
    const { clock, copies, heard } = counts();
    heard(1, { alone: true });
    const held = copies.size();
    clock.ms += MINUTE;
    copies.tellDue();
    expect(copies.size()).toBe(held - 1);
  });
});
