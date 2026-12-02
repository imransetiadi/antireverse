import { modelEngineTag, STAND_IN_ENGINE } from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { OwnedDb, Queryable } from "../src/db/db.ts";
import {
  claimCampaign,
  endCampaign,
  insertCampaign,
  interruptRunningCampaigns,
  setKillSwitch,
  setSuspension,
} from "../src/stores/campaigns.ts";
import {
  campaignSpend,
  markAlertAnnounced,
  recentModelEvents,
  reserveSpend,
  setModelSwitch,
  setModelTrip,
  setSpendCaps,
  settleSpend,
  spendOperatorState,
} from "../src/stores/spend.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 15b, step C, migration 0047 as the request role (`ar_app`): the spend ledger. Money is bigint micro-dollars.
// A reservation is admitted only inside both caps, under one lock; a call's row changes once; the month's total is
// the operator's and outlives the tenant's rows; no tenant reads or writes another's.

const DEC = Date.parse("2026-12-15T10:00:00.000Z");
const KEY = "key_0123456789abcdef01234567";
const CAPS = { campaignCapMicro: 3_000_000, monthCapMicro: 45_000_000, lifetimeCapMicro: 50_000_000 };

describe("migration 0047: the spend ledger", () => {
  let api: TestApi;
  let orgA: string;
  let orgB: string;
  const scope = <R>(organizationId: string, fn: (q: Queryable) => Promise<R>) => api.db.tx({ organizationId }, fn);
  const none = <R>(fn: (q: Queryable) => Promise<R>) => api.db.tx("none", fn);
  const owner = <R>(fn: (q: Queryable) => Promise<R>) => (api.db as OwnedDb).owner(fn);
  const sqlState = async (work: Promise<unknown>): Promise<string | undefined> => {
    try {
      await work;
      return undefined;
    } catch (error) {
      return String((error as { code?: unknown }).code);
    }
  };
  let hosts = 0;
  async function running(organizationId: string, model = true) {
    const campaign = await scope(organizationId, (q) =>
      insertCampaign(q, {
        organizationId,
        id: newId("cmp"),
        targetId: newId("tgt"),
        host: `shop-${++hosts}.acme-shop.io`,
        roeId: "roe_0123456789abcdef01234567",
        roeSha256: "b".repeat(64),
        intensity: "safe-active",
        engine: model ? modelEngineTag("claude-opus-5-5") : STAND_IN_ENGINE,
        createdBy: KEY,
        createdAt: new Date(DEC),
        ...(model ? { modelProcessing: true } : {}),
      }),
    );
    await scope(organizationId, (q) => claimCampaign(q, campaign.id, new Date(DEC), "203.0.113.10"));
    return campaign.id;
  }
  const end = (organizationId: string, id: string) =>
    scope(organizationId, (q) =>
      endCampaign(q, id, { reason: "owner_stop", started: true, checks: null, at: new Date(DEC + 60_000) }),
    );
  /** The caps are the database's, written by its owner (as the API does at its start): no caller names one. */
  const reserve = async (
    organizationId: string,
    campaignId: string,
    turn: number,
    reserveMicro: number,
    over: Partial<typeof CAPS> & { at?: number } = {},
  ) => {
    const { at, ...caps } = over;
    await owner((q) => setSpendCaps(q, { ...CAPS, ...caps }));
    return scope(organizationId, (q) =>
      reserveSpend(q, {
        campaignId,
        turn,
        reserveMicro,
        model: "claude-opus-5-5",
        priceAsOf: "2026-11-03",
        at: new Date(at ?? DEC),
      }),
    );
  };
  const settle = (
    organizationId: string,
    campaignId: string,
    turn: number,
    chargedMicro: number,
    state: "settled" | "unreported" | "anomaly" | "released" = "settled",
    at = DEC + 1_000,
  ) =>
    scope(organizationId, (q) =>
      settleSpend(q, {
        campaignId,
        turn,
        state,
        chargedMicro,
        tokens: state === "settled" ? { input: 10, output: 5, cache_write: 0, cache_read: 0 } : null,
        anomaly: state === "anomaly" ? "over_bound" : null,
        at: new Date(at),
      }),
    );
  const month = (name = "2026-12") => none((q) => spendOperatorState(q, name));
  const reset = () =>
    owner(async (q) => {
      await q.query("DELETE FROM prove_spend");
      await q.query("DELETE FROM prove_spend_months");
      await q.query("UPDATE prove_switch SET model_disabled = false, killed = false, model_tripped = false");
    });

  beforeAll(async () => {
    api = await makeTestApi();
    orgA = (await createOrganization(api, "A")).organization.id;
    orgB = (await createOrganization(api, "B")).organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  it("a reservation is charged in full until the call is settled at its cost; the month's figure follows", async () => {
    await reset();
    const campaign = await running(orgA);
    expect(await reserve(orgA, campaign, 1, 170_000)).toEqual({
      outcome: "reserved",
      monthMicro: 170_000,
      monthCapMicro: 45_000_000,
      alert: null,
    });
    expect(await scope(orgA, (q) => campaignSpend(q, campaign))).toBe(170_000);
    expect(await month()).toMatchObject({ monthMicro: 170_000, unsettledMicro: 170_000 });
    expect(await settle(orgA, campaign, 1, 24_000)).toBe(true);
    expect(await scope(orgA, (q) => campaignSpend(q, campaign))).toBe(24_000);
    expect(await month()).toMatchObject({
      monthMicro: 24_000,
      unsettledMicro: 0,
      organizations: [{ organization_id: orgA, micro_usd: 24_000 }],
    });
    // A row changes once.
    expect(await settle(orgA, campaign, 1, 1)).toBe(false);
    expect(await month()).toMatchObject({ monthMicro: 24_000 });
    // A cost above the reservation is not a cost the ledger takes.
    await reserve(orgA, campaign, 2, 100);
    expect(await sqlState(settle(orgA, campaign, 2, 101))).toBe("23514");
    expect(await sqlState(settle(orgA, campaign, 2, -1))).toBe("23514");
    // A turn is reserved once.
    expect(await sqlState(reserve(orgA, campaign, 2, 100))).toBe("23505");
    await end(orgA, campaign);
  });

  it("the Campaign's cap: a reservation that does not fit is refused and nothing is written; one that fits exactly is taken", async () => {
    await reset();
    const campaign = await running(orgA);
    expect((await reserve(orgA, campaign, 1, 2_999_999)).outcome).toBe("reserved");
    expect(await reserve(orgA, campaign, 2, 2)).toMatchObject({ outcome: "spend_cap_campaign" });
    expect(await scope(orgA, (q) => campaignSpend(q, campaign))).toBe(2_999_999);
    expect((await reserve(orgA, campaign, 2, 1)).outcome).toBe("reserved");
    expect((await reserve(orgA, campaign, 3, 1)).outcome).toBe("spend_cap_campaign");
    expect(await month()).toMatchObject({ monthMicro: 3_000_000 });
    // A cap of 0 — the default — admits nothing; and a negative or absurd reservation is no reservation.
    const other = await running(orgB);
    expect((await reserve(orgB, other, 1, 1, { campaignCapMicro: 0 })).outcome).toBe("spend_cap_campaign");
    expect((await reserve(orgB, other, 1, 1, { monthCapMicro: 0 })).outcome).toBe("spend_cap_month");
    expect(await sqlState(reserve(orgB, other, 1, -5))).toBe("23514");
    // A reservation of nothing is never admitted — not even at an exhausted cap (step C review).
    expect(await sqlState(reserve(orgB, other, 1, 0))).toBe("23514");
    await end(orgA, campaign);
    await end(orgB, other);
  });

  it("the month's cap is one budget across Organizations: two Campaigns cannot both take the last remainder", async () => {
    await reset();
    const a = await running(orgA);
    const b = await running(orgB);
    const caps = { monthCapMicro: 1_000_000 };
    expect((await reserve(orgA, a, 1, 600_000, caps)).outcome).toBe("reserved");
    // 400,000 are left; each asks for 300,000 at the same time.
    const both = await Promise.all([reserve(orgA, a, 2, 300_000, caps), reserve(orgB, b, 1, 300_000, caps)]);
    expect(both.map((entry) => entry.outcome).sort()).toEqual(["reserved", "spend_cap_month"]);
    expect(await month()).toMatchObject({ monthMicro: 900_000, unsettledMicro: 900_000 });
    // Settled below its reservation, the difference is free again.
    await settle(orgA, a, 1, 100_000);
    expect((await reserve(orgB, b, 2, 300_000, caps)).outcome).toBe("reserved");
    expect((await month()).monthMicro).toBe(700_000);
    await end(orgA, a);
    await end(orgB, b);
  });

  it("the month is a calendar month in UTC, and a call belongs to the month it was reserved in", async () => {
    await reset();
    const campaign = await running(orgA);
    const lastSecond = Date.parse("2026-12-31T23:59:59.999Z");
    const firstSecond = Date.parse("2027-01-01T00:00:00.000Z");
    const caps = { monthCapMicro: 1_000 };
    expect((await reserve(orgA, campaign, 1, 1_000, { ...caps, at: lastSecond })).outcome).toBe("reserved");
    expect((await reserve(orgA, campaign, 2, 1, { ...caps, at: lastSecond })).outcome).toBe("spend_cap_month");
    // A new month starts at 00:00 UTC with nothing spent.
    expect((await reserve(orgA, campaign, 2, 600, { ...caps, at: firstSecond })).outcome).toBe("reserved");
    expect(await month("2027-01")).toMatchObject({ monthMicro: 600 });
    // Settled in January, December's call lowers December.
    await settle(orgA, campaign, 1, 400, "settled", firstSecond + 5);
    expect((await month("2026-12")).monthMicro).toBe(400);
    expect((await month("2027-01")).monthMicro).toBe(600);
    expect((await month("2027-02")).monthMicro).toBe(0);
    await end(orgA, campaign);
  });

  it("nothing is reserved while a switch is set, for a Campaign that ended, or for a stand-in's", async () => {
    await reset();
    const campaign = await running(orgA);
    await none((q) => setModelSwitch(q, true, new Date(DEC), "cost review"));
    expect((await reserve(orgA, campaign, 1, 10)).outcome).toBe("model_disabled");
    expect(await month()).toMatchObject({ modelDisabled: true, modelDisabledAt: new Date(DEC).toISOString() });
    await none((q) => setModelSwitch(q, false, new Date(DEC + 1), "done"));
    expect(await month()).toMatchObject({ modelDisabled: false, modelDisabledAt: null });
    await none((q) => setKillSwitch(q, true, new Date(DEC), "drill"));
    expect((await reserve(orgA, campaign, 1, 10)).outcome).toBe("operator_kill");
    await none((q) => setKillSwitch(q, false, new Date(DEC), "drill over"));
    // The Organization's suspension, read in the same statement as the caps.
    await none((q) => setSuspension(q, orgA, true, new Date(DEC), "abuse report"));
    expect((await reserve(orgA, campaign, 1, 10)).outcome).toBe("organization_suspended");
    await none((q) => setSuspension(q, orgA, false, new Date(DEC), "cleared"));
    expect((await reserve(orgA, campaign, 1, 10)).outcome).toBe("reserved");
    await end(orgA, campaign);
    expect((await reserve(orgA, campaign, 2, 10)).outcome).toBe("campaign_ended");
    const standIn = await running(orgA, false);
    expect((await reserve(orgA, standIn, 1, 10)).outcome).toBe("campaign_ended");
    await end(orgA, standIn);
    expect((await month()).monthMicro).toBe(10);
  });

  it("a call that is never settled stays charged: when its Campaign ends, and when a restart interrupts it", async () => {
    await reset();
    const ended = await running(orgA);
    await reserve(orgA, ended, 1, 170_000);
    await end(orgA, ended);
    expect(await month()).toMatchObject({ monthMicro: 170_000, unsettledMicro: 0 });
    // The answer that comes after the end changes nothing: the reservation stays.
    expect(await settle(orgA, ended, 1, 5)).toBe(false);
    const cut = await running(orgB);
    await reserve(orgB, cut, 1, 30_000);
    expect(await none((q) => interruptRunningCampaigns(q, new Date(DEC + 5_000)))).toEqual([
      { organizationId: orgB, campaignId: cut },
    ]);
    expect(await month()).toMatchObject({ monthMicro: 200_000, unsettledMicro: 0 });
    const { rows } = await owner((q) =>
      q.query<{ state: string; charged_micro: unknown }>(
        "SELECT state, charged_micro FROM prove_spend WHERE org_id = $1",
        [orgB],
      ),
    );
    expect(rows.map((row) => [row.state, Number(row.charged_micro)])).toEqual([["unreported", 30_000]]);
  });

  it("the month's figure is the operator's: it does not fall when a tenant's rows are deleted", async () => {
    await reset();
    const campaign = await running(orgA);
    await reserve(orgA, campaign, 1, 500_000);
    await settle(orgA, campaign, 1, 400_000);
    await end(orgA, campaign);
    await owner((q) => q.query("DELETE FROM prove_spend WHERE campaign_id = $1", [campaign]));
    expect(await month()).toMatchObject({ monthMicro: 400_000, organizations: [] });
  });

  it("no tenant reads or changes another's spend; the request role writes only through the ledger's functions", async () => {
    await reset();
    const campaign = await running(orgA);
    await reserve(orgA, campaign, 1, 170_000);
    expect(await scope(orgB, (q) => campaignSpend(q, campaign))).toBe(0);
    expect(await none((q) => campaignSpend(q, campaign))).toBe(0);
    expect((await reserve(orgB, campaign, 2, 10)).outcome).toBe("campaign_ended");
    expect(await settle(orgB, campaign, 1, 1)).toBe(false);
    expect(await scope(orgA, (q) => campaignSpend(q, campaign))).toBe(170_000);
    // The request role reads and writes the ledger through its functions only: not a row, not a month, not a cap.
    for (const sql of [
      "SELECT 1 FROM prove_spend",
      "UPDATE prove_spend SET charged_micro = 0",
      "DELETE FROM prove_spend",
      `INSERT INTO prove_spend (org_id, campaign_id, turn, month, at, state, model, price_as_of, reserved_micro, charged_micro)
       VALUES ('${orgA}', '${campaign}', 9, '2026-12', now(), 'reserved', 'm', '2026-11-03', 1, 1)`,
      "SELECT * FROM prove_spend_months",
      "UPDATE prove_spend_months SET charged_micro = 0",
      "UPDATE prove_switch SET model_disabled = true",
      "UPDATE prove_switch SET campaign_cap_micro = 9000000000, month_cap_micro = 9000000000, lifetime_cap_micro = 9000000000",
      "SELECT campaign_cap_micro FROM prove_switch",
    ])
      expect(await sqlState(scope(orgA, (q) => q.query(sql))), sql).toBe("42501");
    // The reserve function takes no cap: the call with caps of the caller's choice does not exist.
    expect(
      await sqlState(
        scope(orgA, (q) =>
          q.query(
            "SELECT * FROM prove_spend_reserve($1, 2, 1::bigint, 9000000000::bigint, 9000000000::bigint, 'm', '2026-11-03'::date, now())",
            [campaign],
          ),
        ),
      ),
    ).toBe("42883");
    // Even the owner cannot rewrite a call that is final.
    await settle(orgA, campaign, 1, 100);
    expect(
      await sqlState(
        owner((q) => q.query("UPDATE prove_spend SET charged_micro = 1 WHERE campaign_id = $1", [campaign])),
      ),
    ).toBe("23514");
    await end(orgA, campaign);
  });

  it("alerts: each level of the month is reported once, at 50, 80 and 100 per cent", async () => {
    await reset();
    const campaign = await running(orgA);
    const caps = { monthCapMicro: 1_000, campaignCapMicro: 10_000 };
    expect((await reserve(orgA, campaign, 1, 499, caps)).alert).toBeNull();
    expect((await reserve(orgA, campaign, 2, 1, caps)).alert).toBe(50);
    // Settled lower and reserved again past the half: no second alert of that level.
    await settle(orgA, campaign, 2, 0);
    expect((await reserve(orgA, campaign, 3, 1, caps)).alert).toBeNull();
    expect((await reserve(orgA, campaign, 4, 400, caps)).alert).toBe(80);
    expect(await reserve(orgA, campaign, 5, 200, caps)).toMatchObject({ outcome: "spend_cap_month", alert: 100 });
    expect((await reserve(orgA, campaign, 5, 200, caps)).alert).toBeNull();
    expect((await month()).alertLevel).toBe(100);
    // Straight to the cap in one step: the highest level, once.
    await reset();
    expect((await reserve(orgA, campaign, 6, 1_000, caps)).alert).toBe(100);
    await end(orgA, campaign);
  });

  describe("step C review", () => {
    it("the lifetime cap never resets: two months cannot spend more than it, whatever each month's cap allows", async () => {
      await reset();
      const campaign = await running(orgA);
      const caps = { monthCapMicro: 1_000, lifetimeCapMicro: 1_500, campaignCapMicro: 1_000_000 };
      const december = Date.parse("2026-12-10T00:00:00.000Z");
      const january = Date.parse("2027-01-10T00:00:00.000Z");
      expect((await reserve(orgA, campaign, 1, 1_000, { ...caps, at: december })).outcome).toBe("reserved");
      // January's month has room for 1,000; the deployment has 500 left.
      expect((await reserve(orgA, campaign, 2, 501, { ...caps, at: january })).outcome).toBe("spend_cap_lifetime");
      expect((await reserve(orgA, campaign, 2, 500, { ...caps, at: january })).outcome).toBe("reserved");
      expect((await reserve(orgA, campaign, 3, 1, { ...caps, at: january })).outcome).toBe("spend_cap_lifetime");
      expect(await month("2027-01")).toMatchObject({ monthMicro: 500, lifetimeMicro: 1_500, lifetimeCapMicro: 1_500 });
      // Deleting a tenant's rows gives nothing back.
      await owner((q) => q.query("DELETE FROM prove_spend"));
      expect((await month("2027-01")).lifetimeMicro).toBe(1_500);
      // A lifetime cap of 0 — the default — admits nothing.
      expect((await reserve(orgA, campaign, 4, 1, { lifetimeCapMicro: 0 })).outcome).toBe("spend_cap_lifetime");
      await end(orgA, campaign);
    });

    it("M1: after an anomaly nothing is reserved for anyone until an operator clears it — the flag is the database's", async () => {
      await reset();
      const a = await running(orgA);
      const b = await running(orgB);
      expect((await reserve(orgA, a, 1, 10)).outcome).toBe("reserved");
      expect(await none((q) => setModelTrip(q, true, new Date(DEC), "spend anomaly (over_bound)"))).toBe(true);
      expect((await reserve(orgA, a, 2, 10)).outcome).toBe("model_tripped");
      expect((await reserve(orgB, b, 1, 10)).outcome).toBe("model_tripped");
      expect((await month()).modelTripped).toBe(true);
      expect(await none((q) => setModelTrip(q, false, new Date(DEC + 1), "ledger checked"))).toBe(true);
      expect((await reserve(orgB, b, 1, 10)).outcome).toBe("reserved");
      await end(orgA, a);
      await end(orgB, b);
    });

    it("M2: a call the broker refused before sending is released — charged nothing; every other state keeps its rule", async () => {
      await reset();
      const campaign = await running(orgA);
      await reserve(orgA, campaign, 1, 170_000);
      expect(await settle(orgA, campaign, 1, 0, "released")).toBe(true);
      expect(await month()).toMatchObject({ monthMicro: 0, unsettledMicro: 0, lifetimeMicro: 0 });
      await reserve(orgA, campaign, 2, 100);
      expect(await sqlState(settle(orgA, campaign, 2, 1, "released"))).toBe("23514");
      expect(await sqlState(settle(orgA, campaign, 2, 50, "unreported"))).toBe("23514");
      await end(orgA, campaign);
    });

    it("a reserved row that is deleted with its Campaign stops counting as in flight; what was charged stays", async () => {
      await reset();
      const campaign = await running(orgA);
      await reserve(orgA, campaign, 1, 170_000);
      expect(await month()).toMatchObject({ monthMicro: 170_000, unsettledMicro: 170_000 });
      await owner((q) => q.query("DELETE FROM prove_spend WHERE campaign_id = $1", [campaign]));
      expect(await month()).toMatchObject({ monthMicro: 170_000, unsettledMicro: 0 });
      await end(orgA, campaign);
    });

    it("an alert level that was reached and not announced is known: announcing is recorded, and never lowered", async () => {
      await reset();
      const campaign = await running(orgA);
      await reserve(orgA, campaign, 1, 800, { monthCapMicro: 1_000, campaignCapMicro: 10_000 });
      expect(await month()).toMatchObject({ alertLevel: 80, announcedLevel: 0 });
      await none((q) => markAlertAnnounced(q, "2026-12", 80));
      await none((q) => markAlertAnnounced(q, "2026-12", 50));
      expect(await month()).toMatchObject({ alertLevel: 80, announcedLevel: 80 });
      await end(orgA, campaign);
    });

    it("second review: every trip and clearing, every disabling and enabling is kept with its reason — clearing does not erase why it tripped", async () => {
      await reset();
      const before = (await none((q) => recentModelEvents(q, 50))).length;
      await none((q) => setModelTrip(q, true, new Date(DEC), "spend anomaly (unpriced) in Campaign cmp_x"));
      await none((q) => setModelTrip(q, false, new Date(DEC + 60_000), "ledger checked, table updated"));
      await none((q) => setModelSwitch(q, true, new Date(DEC + 120_000), "cost review"));
      await none((q) => setModelSwitch(q, false, new Date(DEC + 180_000), "review done"));
      const events = await none((q) => recentModelEvents(q, 50));
      expect(events.slice(0, events.length - before)).toEqual([
        { at: new Date(DEC + 180_000).toISOString(), kind: "enable", reason: "review done" },
        { at: new Date(DEC + 120_000).toISOString(), kind: "disable", reason: "cost review" },
        { at: new Date(DEC + 60_000).toISOString(), kind: "clear", reason: "ledger checked, table updated" },
        { at: new Date(DEC).toISOString(), kind: "trip", reason: "spend anomaly (unpriced) in Campaign cmp_x" },
      ]);
      // The switch row still says why it tripped.
      const { rows } = await owner((q) =>
        q.query<{ model_tripped: boolean; model_trip_reason: string }>(
          "SELECT model_tripped, model_trip_reason FROM prove_switch",
        ),
      );
      expect(rows).toEqual([{ model_tripped: false, model_trip_reason: "spend anomaly (unpriced) in Campaign cmp_x" }]);
      // Append-only, whoever writes; and the request role reaches it through the function only.
      expect(await sqlState(owner((q) => q.query("UPDATE prove_model_events SET reason = 'x'")))).toBe("23514");
      expect(await sqlState(owner((q) => q.query("DELETE FROM prove_model_events")))).toBe("23514");
      for (const sql of [
        "SELECT 1 FROM prove_model_events",
        "INSERT INTO prove_model_events (at, kind, reason) VALUES (now(), 'clear', 'x')",
      ])
        expect(await sqlState(none((q) => q.query(sql))), sql).toBe("42501");
    });

    it("second review: an answer anomaly is a kind of anomaly the ledger can record", async () => {
      await reset();
      const campaign = await running(orgA);
      await reserve(orgA, campaign, 1, 170_000);
      expect(
        await scope(orgA, (q) =>
          settleSpend(q, {
            campaignId: campaign,
            turn: 1,
            state: "anomaly",
            chargedMicro: 170_000,
            tokens: null,
            anomaly: "answer",
            at: new Date(DEC),
          }),
        ),
      ).toBe(true);
      await end(orgA, campaign);
    });
  });
});
