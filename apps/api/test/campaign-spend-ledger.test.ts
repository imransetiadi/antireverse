import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CAMPAIGN_MODEL_LIMITS,
  MODEL_TOOLS,
  type ModelPrice,
  modelEngineTag,
  reserveModelCall,
  SPEND_LIMITS,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import type { BrokerAnswer } from "@antireverse/prove";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startModelEngine } from "../src/campaign/model-engine.ts";
import { MODEL_SYSTEM_PROMPT } from "../src/campaign/model-host.ts";
import { loadPriceTable, priceOf } from "../src/campaign/prices.ts";
import { createSpendLedger, type SpendAlert } from "../src/campaign/spend.ts";
import type { OwnedDb, Queryable } from "../src/db/db.ts";
import { claimCampaign, endCampaign, insertCampaign } from "../src/stores/campaigns.ts";
import { campaignSpend, setModelSwitch, setModelTrip, setSpendCaps, spendOperatorState } from "../src/stores/spend.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 15b, step C: the price table and the ledger as the host uses it — a worst-case reservation committed BEFORE
// each model call, and one defined charge for everything that can come back: the unfavourable one.

const OPUS: ModelPrice = {
  input: 4_000_000,
  output: 20_000_000,
  cache_read: 200_000,
  cache_write: 5_000_000,
  as_of: "2026-11-03",
  source: "test",
};
const MODEL = "claude-opus-5-5";
const NOW = Date.parse("2026-12-15T10:00:00.000Z");

describe("the price table", () => {
  it("the table in the repository is valid and prices the model the owner chose; prices are never inferred", () => {
    const table = loadPriceTable();
    expect(priceOf(table, MODEL, new Date(NOW))).toEqual({ ok: true, price: table.models[MODEL] });
    expect(table.models[MODEL]).toMatchObject({
      input: 4_000_000,
      output: 20_000_000,
      cache_read: 200_000,
      cache_write: 5_000_000,
    });
    // No entry: no price — not the price of a model with a similar name.
    for (const other of ["claude-opus-5-5-20261101", "claude-opus", "CLAUDE-OPUS-5-5", "", "__proto__", "constructor"])
      expect(priceOf(table, other, new Date(NOW)), other).toEqual({ ok: false, reason: "price_missing" });
  });

  it("an entry older than 90 days, or dated in the future, prices nothing", () => {
    const table = { models: { [MODEL]: OPUS } };
    const day = 86_400_000;
    const asOf = Date.parse("2026-11-03T00:00:00.000Z");
    expect(priceOf(table, MODEL, new Date(asOf + SPEND_LIMITS.priceMaxAgeDays * day)).ok).toBe(true);
    expect(priceOf(table, MODEL, new Date(asOf + (SPEND_LIMITS.priceMaxAgeDays + 1) * day))).toEqual({
      ok: false,
      reason: "price_stale",
    });
    expect(priceOf(table, MODEL, new Date(asOf - 2 * day))).toEqual({ ok: false, reason: "price_stale" });
  });

  it("a file that is not a price table stops the start: nothing is guessed from it", () => {
    const directory = mkdtempSync(join(tmpdir(), "ar-prices-"));
    try {
      const file = join(directory, "prices.json");
      for (const content of [
        "{",
        "{}",
        JSON.stringify({ models: { m: { ...OPUS, input: 4.5 } } }),
        JSON.stringify({ models: { m: { ...OPUS, input: "4000000" } } }),
      ]) {
        writeFileSync(file, content);
        expect(() => loadPriceTable(file), content).toThrow(TypeError);
      }
      expect(() => loadPriceTable(join(directory, "none.json"))).toThrow(TypeError);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it("the allowance covers what the broker adds to every call, twice over", () => {
    const added =
      Buffer.byteLength(MODEL_SYSTEM_PROMPT, "utf8") + Buffer.byteLength(JSON.stringify(MODEL_TOOLS), "utf8");
    expect(added * 2).toBeLessThanOrEqual(SPEND_LIMITS.systemAllowanceTokens);
  });
});

describe("step C review: the price file and the engine's start", () => {
  it("a model id that appears twice in the price file is refused: the last one does not win silently", () => {
    const directory = mkdtempSync(join(tmpdir(), "ar-prices-"));
    try {
      const file = join(directory, "prices.json");
      const entry = JSON.stringify(OPUS);
      const cheap = JSON.stringify({ ...OPUS, input: 1, cache_write: 1, cache_read: 1, output: 1 });
      writeFileSync(file, `{"models":{"${MODEL}":${entry},"other":${entry},"${MODEL}":${cheap}}}`);
      expect(() => loadPriceTable(file)).toThrow(/twice/);
      // The same id written with an escape is the same id.
      writeFileSync(file, `{"models":{"${MODEL}":${entry},"claude-opus-5\\u002d5":${cheap}}}`);
      expect(() => loadPriceTable(file)).toThrow(/twice/);
      // A quote inside a name does not end the name.
      writeFileSync(file, `{"models":{"a\\"b":${entry},"a\\"b":${cheap}}}`);
      expect(() => loadPriceTable(file)).toThrow(/twice/);
      // Second review: a RATE written twice inside one entry — the cheap one would win silently.
      writeFileSync(file, `{"models":{"${MODEL}":${entry.replace('"input":4000000', '"input":4000000,"input":1')}}}`);
      expect(() => loadPriceTable(file)).toThrow(/twice/);
      writeFileSync(file, `{"models":{"${MODEL}":${entry}},"models":{"${MODEL}":${cheap}}}`);
      expect(() => loadPriceTable(file)).toThrow(/twice/);
      // A member name that repeats inside different entries is no duplicate.
      writeFileSync(file, `{"models":{"${MODEL}":${entry},"other":${entry}}}`);
      expect(Object.keys(loadPriceTable(file).models)).toEqual([MODEL, "other"]);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  const engine = (over: Record<string, unknown> = {}, prices = { models: { [MODEL]: OPUS } }, at = NOW) =>
    startModelEngine({
      env: {},
      // Campaigns off: nothing is started — the configuration is all that is read.
      campaignsEnabled: false,
      now: () => new Date(at),
      testing: {
        model: MODEL,
        providerBaseUrl: "http://127.0.0.1:9",
        prices,
        spend: { campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "50" },
        ...over,
      },
    });

  it("the configured model id is always an accepted served id, beside the dated ids its entry lists", async () => {
    const listed = await engine({}, { models: { [MODEL]: { ...OPUS, served: ["claude-opus-5-5-20261101"] } } });
    expect(listed.spendConfig()?.served).toEqual([MODEL, "claude-opus-5-5-20261101"]);
    expect((await engine()).spendConfig()?.served).toEqual([MODEL]);
  });

  it("the price is read again at every Campaign's start: an entry that has grown stale since the start prices nothing", async () => {
    const started = await engine();
    expect(started.spendConfig(new Date(NOW))).not.toBeNull();
    expect(started.spendConfig(new Date(Date.parse("2026-11-03T00:00:00.000Z") + 91 * 86_400_000))).toBeNull();
  });

  it("three caps, each above 0 and in order — one Campaign, the month, the lifetime; the lifetime's default is 0", async () => {
    const reason = async (spend: Record<string, string>) =>
      (
        await startModelEngine({
          env: {},
          campaignsEnabled: true,
          now: () => new Date(NOW),
          testing: {
            model: MODEL,
            providerBaseUrl: "http://127.0.0.1:9",
            prices: { models: { [MODEL]: OPUS } },
            spend: spend as never,
          },
        })
      ).state().reason;
    expect(await reason({ campaignUsdMax: "3", monthUsdMax: "45" })).toBe("spend_cap_unset");
    expect(await reason({ campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "0" })).toBe("spend_cap_unset");
    expect(await reason({ campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "44.99" })).toBe("spend_cap_order");
    expect(await reason({ campaignUsdMax: "46", monthUsdMax: "45", lifetimeUsdMax: "50" })).toBe("spend_cap_order");
    // In order, and without a key: the next missing thing is named — the caps are not.
    expect(await reason({ campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "50" })).toBe("key_missing");
    await expect(reason({ campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "fifty" })).rejects.toThrow(
      /AR_PROVE_SPEND_LIFETIME_USD_MAX/,
    );
  });

  it("step D: the real-provider path is chosen by the evaluation command's own option — by no environment variable — and cannot run inside a test", async () => {
    const env = () => ({
      AR_PROVE_ENGINE: "model",
      AR_PROVE_MODEL: MODEL,
      AR_PROVE_MODEL_KEY: "test-key-not-a-key",
      AR_PROVE_SPEND_CAMPAIGN_USD_MAX: "3",
      AR_PROVE_SPEND_MONTH_USD_MAX: "45",
      AR_PROVE_SPEND_LIFETIME_USD_MAX: "50",
    });
    const proven = { denied: true, reason: null } as const;
    // Whatever the environment says — also variables that sound like a switch — the service stays off.
    for (const extra of [
      {},
      { AR_PROVE_EVALUATION: "1" },
      { AR_PROVE_MODEL_ON: "1", AR_PROVE_ENGINE_ON: "true", AR_PROVE_ALLOW_PROVIDER: "1", NODE_ENV: "production" },
      { ANTHROPIC_API_KEY: "test-key-not-a-key", ANTHROPIC_BASE_URL: "http://127.0.0.1:9" },
    ]) {
      const started = await startModelEngine({
        env: { ...env(), ...extra },
        campaignsEnabled: true,
        sandbox: proven,
        now: () => new Date(NOW),
      });
      expect(started.state(), JSON.stringify(extra)).toMatchObject({ on: false, reason: "evaluation_only" });
      expect(started.broker()).toBeNull();
    }
    // The evaluation command's option selects the real path: inside a test run the broker refuses to be started
    // for the provider's own host (the guard of step A), so nothing is dialled — and the key variable is gone.
    const held = env();
    const evaluation = await startModelEngine({
      env: held,
      campaignsEnabled: true,
      sandbox: proven,
      evaluation: { key: "test-key-not-a-key" },
      now: () => new Date(NOW),
    });
    expect(evaluation.state()).toMatchObject({ on: false, reason: "broker_not_started" });
    expect(evaluation.broker()).toBeNull();
    expect(held.AR_PROVE_MODEL_KEY).toBeUndefined();
    // And it does not lift one precondition: an unproven sandbox, a missing cap, a missing price, a missing key.
    const off = async (
      over: Record<string, string | undefined>,
      sandbox = proven as { denied: boolean; reason: null | "no_wrapper" },
    ) =>
      (
        await startModelEngine({
          env: { ...env(), ...over },
          campaignsEnabled: true,
          sandbox,
          evaluation: { key: "test-key-not-a-key" },
          now: () => new Date(NOW),
        })
      ).state().reason;
    expect(await off({}, { denied: false, reason: "no_wrapper" })).toBe("network_denial_unproven");
    expect(await off({ AR_PROVE_SPEND_LIFETIME_USD_MAX: undefined })).toBe("spend_cap_unset");
    expect(await off({ AR_PROVE_MODEL: "claude-unknown" })).toBe("price_missing");
    // (The evaluation's key is the command's: its absence is tested with the pre-flight above.)
  });

  it("pre-flight review: the evaluation selects the engine itself, takes the key from the command — never from the environment — and its pre-flight is the real start up to the broker", async () => {
    const env = () => ({
      AR_PROVE_MODEL: MODEL,
      AR_PROVE_SPEND_CAMPAIGN_USD_MAX: "3",
      AR_PROVE_SPEND_MONTH_USD_MAX: "45",
      AR_PROVE_SPEND_LIFETIME_USD_MAX: "50",
    });
    const proven = { denied: true, reason: null } as const;
    const start = (over: Record<string, unknown> = {}, envOver: Record<string, string | undefined> = {}) =>
      startModelEngine({
        env: { ...env(), ...envOver },
        campaignsEnabled: true,
        sandbox: proven,
        evaluation: { key: "test-key-not-a-key", preflight: true },
        now: () => new Date(NOW),
        ...over,
      });
    // No AR_PROVE_ENGINE in the environment: the evaluation selects the engine in code. The pre-flight passes
    // every check of the real start and constructs no broker.
    const ready = await start();
    expect(ready.state()).toEqual({ selected: true, on: false, reason: null, model: MODEL });
    expect(ready.broker()).toBeNull();
    // The same start without the pre-flight goes on to the broker — which a test run refuses for the real host.
    const real = await start({ evaluation: { key: "test-key-not-a-key" } });
    expect(real.state()).toMatchObject({ on: false, reason: "broker_not_started" });
    // Each precondition is the real one.
    expect((await start({}, { AR_PROVE_SPEND_LIFETIME_USD_MAX: undefined })).state().reason).toBe("spend_cap_unset");
    expect((await start({}, { AR_PROVE_MODEL: "claude-unknown" })).state().reason).toBe("price_missing");
    expect((await start({ sandbox: { denied: false, reason: "no_wrapper" } })).state().reason).toBe(
      "network_denial_unproven",
    );
    expect((await start({ evaluation: { key: "", preflight: true } })).state().reason).toBe("key_missing");
    expect((await start({ tripped: true })).state().reason).toBe("spend_anomaly");
    // A value of AR_PROVE_ENGINE that is not one still stops the start; a key in the environment is never the
    // evaluation's key — it is deleted, and the key the command read is the one used.
    await expect(start({}, { AR_PROVE_ENGINE: "bogus" })).rejects.toThrow(/AR_PROVE_ENGINE/);
    const held: Record<string, string | undefined> = { ...env(), AR_PROVE_MODEL_KEY: "another-made-up-key" };
    await startModelEngine({
      env: held,
      campaignsEnabled: true,
      sandbox: proven,
      evaluation: { key: "", preflight: true },
      now: () => new Date(NOW),
    }).then((engine) => {
      expect(engine.state().reason).toBe("key_missing");
    });
    expect(held.AR_PROVE_MODEL_KEY).toBeUndefined();
  });

  it("M1: an anomaly that no operator cleared keeps the engine off after a restart", async () => {
    const tripped = await startModelEngine({
      env: { AR_PROVE_MODEL_KEY: "test-key-not-a-key" },
      campaignsEnabled: true,
      tripped: true,
      now: () => new Date(NOW),
      testing: {
        model: MODEL,
        providerBaseUrl: "http://127.0.0.1:9",
        prices: { models: { [MODEL]: OPUS } },
        spend: { campaignUsdMax: "3", monthUsdMax: "45", lifetimeUsdMax: "50" },
      },
    });
    expect(tripped.state()).toMatchObject({ on: false, reason: "spend_anomaly" });
    expect(tripped.broker()).toBeNull();
  });
});

describe("the ledger", () => {
  let api: TestApi;
  let org: string;
  let other: string;
  let hosts = 0;
  const clock = { ms: NOW };
  const scope = <R>(organizationId: string, fn: (q: Queryable) => Promise<R>) => api.db.tx({ organizationId }, fn);
  const owner = <R>(fn: (q: Queryable) => Promise<R>) => (api.db as OwnedDb).owner(fn);
  async function running(organizationId: string) {
    const campaign = await scope(organizationId, (q) =>
      insertCampaign(q, {
        organizationId,
        id: newId("cmp"),
        targetId: newId("tgt"),
        host: `shop-${++hosts}.acme-shop.io`,
        roeId: "roe_0123456789abcdef01234567",
        roeSha256: "b".repeat(64),
        intensity: "safe-active",
        engine: modelEngineTag(MODEL),
        createdBy: "key_0123456789abcdef01234567",
        createdAt: new Date(NOW),
        modelProcessing: true,
      }),
    );
    await scope(organizationId, (q) => claimCampaign(q, campaign.id, new Date(NOW), "203.0.113.10"));
    return campaign.id;
  }
  const end = (organizationId: string, id: string) =>
    scope(organizationId, (q) =>
      endCampaign(q, id, { reason: "owner_stop", started: true, checks: null, at: new Date(NOW + 60_000) }),
    );
  const reset = () =>
    owner(async (q) => {
      await q.query("DELETE FROM prove_spend");
      await q.query("DELETE FROM prove_spend_months");
      await q.query("UPDATE prove_switch SET model_disabled = false, model_tripped = false");
    });
  /** A ledger, with the operator's caps written to the database by its owner — as the API does at its start. */
  async function ledger(caps: { campaign?: number; month?: number; lifetime?: number } = {}) {
    await owner((q) =>
      setSpendCaps(q, {
        campaignCapMicro: caps.campaign ?? 3_000_000,
        monthCapMicro: caps.month ?? 45_000_000,
        lifetimeCapMicro: caps.lifetime ?? 50_000_000,
      }),
    );
    const alerts: SpendAlert[] = [];
    const anomalies: string[] = [];
    let ceilings = 0;
    const made = createSpendLedger({
      db: api.db,
      model: MODEL,
      price: OPUS,
      now: () => new Date(clock.ms),
      alert: (alert) => void alerts.push(alert),
      onAnomaly: (kind) => void anomalies.push(kind),
      onCeiling: () => {
        ceilings += 1;
      },
    });
    return { ledger: made, alerts, anomalies, ceilings: () => ceilings };
  }
  const usage = (input: unknown, output: unknown, write: unknown = 0, read: unknown = 0) => ({
    input_tokens: input,
    output_tokens: output,
    cache_creation_input_tokens: write,
    cache_read_input_tokens: read,
  });
  const answered = (reported: Record<string, unknown> | null, model: string | null = MODEL): BrokerAnswer => ({
    ok: true,
    stop: "tool_use",
    model,
    usage: reported,
    content: "[]",
    tools: 0,
    tool: null,
  });
  const rowsOf = async (organizationId: string, campaignId: string) =>
    (
      await owner((q) =>
        q.query<Record<string, unknown>>(
          "SELECT turn, state, reserved_micro, charged_micro, input_tokens, output_tokens, anomaly FROM prove_spend WHERE org_id = $1 AND campaign_id = $2 ORDER BY turn",
          [organizationId, campaignId],
        ),
      )
    ).rows.map((row) => ({
      turn: row.turn,
      state: row.state,
      reserved: Number(row.reserved_micro),
      charged: Number(row.charged_micro),
      input: row.input_tokens === null ? null : Number(row.input_tokens),
      output: row.output_tokens === null ? null : Number(row.output_tokens),
      anomaly: row.anomaly,
    }));

  beforeAll(async () => {
    api = await makeTestApi();
    org = (await createOrganization(api, "A")).organization.id;
    other = (await createOrganization(api, "B")).organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  it("reserves the worst case of what is forwarded before the call, then charges the reported cost", async () => {
    await reset();
    const campaign = await running(org);
    const { ledger: l } = await ledger();
    const spend = l.forCampaign(org, campaign);
    const reserved = await spend.reserve(1, 10_000);
    const bound = reserveModelCall(OPUS, 10_000);
    expect(reserved).toEqual({ ok: true, bound });
    // Committed before anything is asked of a model: another connection's view already holds it.
    expect(await rowsOf(org, campaign)).toEqual([
      { turn: 1, state: "reserved", reserved: 170_000, charged: 170_000, input: null, output: null, anomaly: null },
    ]);
    expect(await spend.settle(1, bound, answered(usage(1_000, 500, 2_000, 20_000)), [MODEL])).toEqual({
      anomaly: null,
    });
    expect(await rowsOf(org, campaign)).toEqual([
      { turn: 1, state: "settled", reserved: 170_000, charged: 28_000, input: 1_000, output: 500, anomaly: null },
    ]);
    await end(org, campaign);
  });

  it("every way a call can come back has one charge, and it is the unfavourable one", async () => {
    await reset();
    const campaign = await running(org);
    const { ledger: l, anomalies } = await ledger();
    const spend = l.forCampaign(org, campaign);
    const bound = reserveModelCall(OPUS, 1_000);
    const full = bound.micro_usd;
    const cases: [
      string,
      BrokerAnswer,
      { state: string; charged: number; anomaly: string | null; input: number | null },
    ][] = [
      // No usage report at all: aborted by a stop, a timeout, a provider error after the request went out, a broker
      // that crashed in the middle of the call, the broker's own ceiling.
      ["aborted", { ok: false, error: "aborted" }, { state: "unreported", charged: full, anomaly: null, input: null }],
      ["timeout", { ok: false, error: "timeout" }, { state: "unreported", charged: full, anomaly: null, input: null }],
      // An answer the broker refused to pass on (D-185): sent and billed, and an anomaly.
      [
        "answer anomaly",
        { ok: false, error: "answer_anomaly" },
        { state: "anomaly", charged: full, anomaly: "answer", input: null },
      ],
      [
        "provider error",
        { ok: false, error: "provider_error" },
        { state: "unreported", charged: full, anomaly: null, input: null },
      ],
      [
        "broker crash",
        { ok: false, error: "unavailable" },
        { state: "unreported", charged: full, anomaly: null, input: null },
      ],
      // Refused by the broker BEFORE sending — its ceiling, a trip, a transcript that is not one: it says so itself,
      // nothing went out, nothing is charged (M2).
      ["ceiling", { ok: false, error: "ceiling" }, { state: "released", charged: 0, anomaly: null, input: null }],
      ["tripped", { ok: false, error: "tripped" }, { state: "released", charged: 0, anomaly: null, input: null }],
      [
        "malformed request",
        { ok: false, error: "malformed_request" },
        { state: "released", charged: 0, anomaly: null, input: null },
      ],
      // A class the table does not price: a cache write with the one-hour lifetime, an unknown usage field (H1).
      [
        "one-hour cache write",
        answered({ ...usage(10, 10, 5), cache_creation_1h_tokens: 5 }),
        { state: "anomaly", charged: full, anomaly: "unpriced", input: 10 },
      ],
      [
        "unpriced field",
        answered({ ...usage(10, 10), unpriced: ["server_tool_use"] }),
        { state: "anomaly", charged: full, anomaly: "unpriced", input: 10 },
      ],
      // An answer without a usage report, with a truncated one, with one that is not numbers.
      ["no usage", answered(null), { state: "anomaly", charged: full, anomaly: "missing", input: null }],
      [
        "truncated usage",
        answered({ input_tokens: 12 }),
        { state: "anomaly", charged: full, anomaly: "malformed", input: null },
      ],
      [
        "malformed usage",
        answered(usage("many", -4)),
        { state: "anomaly", charged: full, anomaly: "malformed", input: null },
      ],
      // More than was reserved: the reservation is charged (the cap holds: D-180) and the claim is kept.
      [
        "over the bound",
        answered(usage(9_000_000, 10)),
        { state: "anomaly", charged: full, anomaly: "over_bound", input: 9_000_000 },
      ],
      // Another model than the configured one served: its prices are not ours to assume.
      [
        "another model",
        answered(usage(10, 10), "claude-opus-9"),
        { state: "anomaly", charged: full, anomaly: "served_model", input: 10 },
      ],
      [
        "no model named",
        answered(usage(10, 10), null),
        { state: "anomaly", charged: full, anomaly: "served_model", input: 10 },
      ],
      // The plain case, and a free one.
      ["reported", answered(usage(10, 10)), { state: "settled", charged: 240, anomaly: null, input: 10 }],
      ["zero", answered(usage(0, 0)), { state: "settled", charged: 0, anomaly: null, input: 0 }],
    ];
    let turn = 0;
    for (const [name, answer, expected] of cases) {
      turn += 1;
      expect(await spend.reserve(turn, 1_000), name).toMatchObject({ ok: true });
      const settled = await spend.settle(turn, bound, answer, [MODEL]);
      expect(settled.anomaly, name).toBe(expected.anomaly);
      const row = (await rowsOf(org, campaign)).at(-1);
      expect(row, name).toMatchObject({ turn, reserved: full, ...expected });
    }
    expect(anomalies).toEqual([
      "answer",
      "unpriced",
      "unpriced",
      "missing",
      "malformed",
      "malformed",
      "over_bound",
      "served_model",
      "served_model",
    ]);
    // A dated id of the same model is accepted only when it is listed.
    await spend.reserve(turn + 1, 1_000);
    expect(
      await spend.settle(turn + 1, bound, answered(usage(1, 1), "claude-opus-5-5-20261101"), [
        MODEL,
        "claude-opus-5-5-20261101",
      ]),
    ).toEqual({ anomaly: null });
    await end(org, campaign);
  });

  it("at a cap nothing is reserved and the Campaign is told which cap; a switch ends it as the operator's stop", async () => {
    await reset();
    const campaign = await running(org);
    const second = await running(other);
    const tight = await ledger({ campaign: 200_000, month: 300_000 });
    const spend = tight.ledger.forCampaign(org, campaign);
    expect((await spend.reserve(1, 1_000)).ok).toBe(true); // 125,000
    expect(await spend.reserve(2, 1_000)).toEqual({ ok: false, end: "spend_cap_campaign" });
    // The same month's cap for another Organization's Campaign, whose own cap has room.
    const elsewhere = (await ledger({ campaign: 1_000_000, month: 300_000 })).ledger.forCampaign(other, second);
    expect((await elsewhere.reserve(1, 1_000)).ok).toBe(true); // 250,000 this month
    expect(await elsewhere.reserve(2, 0)).toEqual({ ok: false, end: "spend_cap_month" });
    expect((await rowsOf(other, second)).map((row) => row.turn)).toEqual([1]);
    // What a hostile child may hand over at most in one turn is priced above the owner's cap: never sent.
    const real = await ledger();
    const big = await real.ledger.forCampaign(other, second).reserve(3, CAMPAIGN_MODEL_LIMITS.transcriptBytesMax);
    expect(big).toEqual({ ok: false, end: "spend_cap_campaign" });
    await api.db.tx("none", (q) => setModelSwitch(q, true, new Date(NOW), "review"));
    expect(await real.ledger.forCampaign(other, second).reserve(3, 0)).toEqual({ ok: false, end: "operator_kill" });
    await api.db.tx("none", (q) => setModelSwitch(q, false, new Date(NOW), "done"));
    await end(org, campaign);
    await end(other, second);
    // A Campaign that ended: no reason of the ledger's — the caller's own end stands.
    expect(await real.ledger.forCampaign(org, campaign).reserve(9, 0)).toEqual({ ok: false, end: null });
  });

  it("for every sequence of answers, recorded spend never passes either cap — the overshoot is 0 (property)", async () => {
    let state = 2026;
    const next = (max: number) => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state % (max + 1);
    };
    const caps = { campaign: 600_000, month: 1_500_000 };
    for (let round = 0; round < 6; round++) {
      await reset();
      const { ledger: l } = await ledger(caps);
      const campaigns = [await running(org), await running(other)];
      const turns = [0, 0];
      for (let step = 0; step < 40; step++) {
        const who = next(1);
        const organizationId = who === 0 ? org : other;
        const campaign = campaigns[who] as string;
        const spend = l.forCampaign(organizationId, campaign);
        const bytes = next(60_000);
        const turn = (turns[who] as number) + 1;
        turns[who] = turn;
        const reserved = await spend.reserve(turn, bytes);
        if (reserved.ok) {
          const { bound } = reserved;
          const kind = next(9);
          const answer: BrokerAnswer =
            kind === 0
              ? { ok: false, error: "timeout" }
              : kind === 1
                ? answered(null)
                : kind === 2
                  ? answered(usage(next(5_000_000_000), next(1_000_000))) // large
                  : kind === 3
                    ? answered(usage(-next(100) - 1, 5)) // negative
                    : kind === 4
                      ? answered(usage(10, 10), "another-model")
                      : kind === 5
                        ? answered(usage(0, 0)) // zero
                        : answered(usage(next(bound.input_tokens), next(bound.output_tokens)));
          const settled = await spend.settle(turn, bound, answer, [MODEL]);
          if (kind >= 1 && kind <= 4 && !(kind === 2 && settled.anomaly === null))
            expect(settled.anomaly).not.toBeNull();
        } else expect(["spend_cap_campaign", "spend_cap_month"]).toContain(reserved.end);
        // After every step, read from the database: neither cap is passed, by nothing.
        for (const [index, id] of campaigns.entries()) {
          const spent = await scope(index === 0 ? org : other, (q) => campaignSpend(q, id));
          expect(spent).toBeLessThanOrEqual(caps.campaign);
        }
        const month = await api.db.tx("none", (q) => spendOperatorState(q, "2026-12"));
        expect(month.monthMicro).toBeLessThanOrEqual(caps.month);
        expect(month.unsettledMicro).toBe(0);
      }
      await end(org, campaigns[0] as string);
      await end(other, campaigns[1] as string);
    }
  });

  it("the operator is alerted at 50, 80 and 100 per cent of the month, each once, with the figures", async () => {
    await reset();
    const campaign = await running(org);
    const { ledger: l, alerts } = await ledger({ campaign: 10_000_000, month: 500_000 });
    const spend = l.forCampaign(org, campaign);
    await spend.reserve(1, 9_000); // 165,000: under half
    await spend.reserve(2, 9_000); // 330,000: past half
    await spend.reserve(3, 6_000); // 150,000 more: 480,000, past 80 per cent
    expect(await spend.reserve(4, 0)).toEqual({ ok: false, end: "spend_cap_month" });
    await spend.reserve(5, 0);
    expect(alerts).toEqual([
      { level: 50, month: "2026-12", monthMicro: 330_000, capMicro: 500_000 },
      { level: 80, month: "2026-12", monthMicro: 480_000, capMicro: 500_000 },
      { level: 100, month: "2026-12", monthMicro: 480_000, capMicro: 500_000 },
    ]);
    // A new month, by the injected clock: a fresh budget and fresh alerts.
    clock.ms = Date.parse("2027-01-01T00:00:00.000Z");
    expect((await spend.reserve(6, 9_000)).ok).toBe(true);
    expect(alerts).toHaveLength(3);
    clock.ms = NOW;
    await end(org, campaign);
  });

  it("step C review: the lifetime cap, a trip and the broker's ceiling each stop the next call, with their own reason", async () => {
    await reset();
    const campaign = await running(org);
    const capped = await ledger({ campaign: 200_000, month: 200_000, lifetime: 200_000 });
    const spend = capped.ledger.forCampaign(org, campaign);
    expect((await spend.reserve(1, 1_000)).ok).toBe(true); // 125,000
    const bound = reserveModelCall(OPUS, 1_000);
    await spend.settle(1, bound, answered(usage(10, 10)), [MODEL]);
    // The Campaign and the month have room again (240 charged); the deployment's lifetime is what a wider month
    // cannot buy back.
    const wide = await ledger({ campaign: 200_000, month: 45_000_000, lifetime: 100_000 });
    expect(await wide.ledger.forCampaign(org, campaign).reserve(2, 1_000)).toEqual({
      ok: false,
      end: "spend_cap_lifetime",
    });
    // The broker's ceiling refused: the ledger releases the call and tells the engine, once.
    const room = await ledger();
    const again = room.ledger.forCampaign(org, campaign);
    expect((await again.reserve(2, 1_000)).ok).toBe(true);
    expect(await again.settle(2, bound, { ok: false, error: "ceiling" }, [MODEL])).toEqual({ anomaly: null });
    expect(room.ceilings()).toBe(1);
    expect(await scope(org, (q) => campaignSpend(q, campaign))).toBe(240);
    // A trip in the database: nothing more is reserved, for anyone, and the Campaign ends as unavailable.
    await api.db.tx("none", (q) => setModelTrip(q, true, new Date(NOW), "spend anomaly (over_bound)"));
    expect(await again.reserve(3, 0)).toEqual({ ok: false, end: "model_unavailable" });
    await api.db.tx("none", (q) => setModelTrip(q, false, new Date(NOW), "checked"));
    await end(org, campaign);
  });

  it("a ledger that cannot be written ends the Campaign before anything is sent", async () => {
    const broken = createSpendLedger({
      db: { tx: async () => Promise.reject(new Error("database gone")) } as never,
      model: MODEL,
      price: OPUS,
      now: () => new Date(NOW),
    });
    expect(await broken.forCampaign(org, "cmp_0123456789abcdef01234567").reserve(1, 10)).toEqual({
      ok: false,
      end: "engine_error",
    });
    expect(
      await broken
        .forCampaign(org, "cmp_0123456789abcdef01234567")
        .settle(1, reserveModelCall(OPUS, 10), answered(usage(1, 1)), [MODEL]),
    ).toEqual({ anomaly: null, failed: true });
  });
});
