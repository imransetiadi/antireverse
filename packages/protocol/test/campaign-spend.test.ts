import { describe, expect, it } from "vitest";
import {
  CAMPAIGN_END_REASONS,
  CAMPAIGN_MODEL_LIMITS,
  CampaignReportSchema,
  formatUsdCents,
  judgeModelUsage,
  MODEL_ENGINE_OFF_REASONS,
  MODEL_ENGINE_VARIABLES,
  MODEL_INPUT_RATES,
  MODEL_OUTPUT_RATES,
  type ModelPrice,
  ModelPriceSchema,
  ModelPriceTableSchema,
  microUsdOfTokens,
  modelReportSummary,
  ProveOperatorStateSchema,
  parseUsdCap,
  reserveModelCall,
  SPEND_LIMITS,
  spendAlertLevel,
  spendMonth,
  usdCentsUp,
} from "../src/index.ts";

// Slice 15b, step C: money. Integer micro-dollars everywhere; prices are integers per million tokens; every rounding
// is up, against us. A reservation is the worst case of one call: what the host forwards, byte for byte, priced at
// the dearest input rate, and the whole of `max_tokens` at the output rate.

const OPUS: ModelPrice = {
  input: 4_000_000,
  output: 20_000_000,
  cache_read: 200_000,
  cache_write: 5_000_000,
  as_of: "2026-11-03",
  source: "test",
};
/** A seeded generator (no dependency): the same thousand cases every run. */
function seeded(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
  return { int: (max: number) => next() % (max + 1) };
}
const usage = (input: unknown, output: unknown, write: unknown = 0, read: unknown = 0) => ({
  input_tokens: input,
  output_tokens: output,
  cache_creation_input_tokens: write,
  cache_read_input_tokens: read,
});

describe("micro-dollars", () => {
  it("a price is an integer of micro-dollars per million tokens; the cost of tokens is rounded up", () => {
    expect(microUsdOfTokens(1_000_000, 4_000_000)).toBe(4_000_000);
    expect(microUsdOfTokens(1, 4_000_000)).toBe(4);
    expect(microUsdOfTokens(1, 200_000)).toBe(1); // 0.2 of a micro-dollar: up
    expect(microUsdOfTokens(3, 200_000)).toBe(1);
    expect(microUsdOfTokens(6, 200_000)).toBe(2);
    expect(microUsdOfTokens(0, 4_000_000)).toBe(0);
    for (const bad of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER, "1"])
      expect(() => microUsdOfTokens(bad as number, 4_000_000)).toThrow(RangeError);
    expect(() => microUsdOfTokens(1, 0.5)).toThrow(RangeError);
  });

  it("never below the exact cost, never a whole micro-dollar above it, always an integer (property)", () => {
    const random = seeded(15);
    for (let round = 0; round < 2_000; round++) {
      const tokens = random.int(50_000_000);
      const price = random.int(100_000_000);
      const cost = microUsdOfTokens(tokens, price);
      expect(Number.isSafeInteger(cost)).toBe(true);
      const exact = BigInt(tokens) * BigInt(price);
      expect(BigInt(cost) * 1_000_000n >= exact).toBe(true);
      expect(cost === 0 || (BigInt(cost) - 1n) * 1_000_000n < exact).toBe(true);
    }
  });

  it("a cap is read from text without a float: dollars with at most six decimals; anything else is refused", () => {
    expect(parseUsdCap("3")).toBe(3_000_000);
    expect(parseUsdCap("3.00")).toBe(3_000_000);
    expect(parseUsdCap("45")).toBe(45_000_000);
    expect(parseUsdCap("0.1")).toBe(100_000);
    expect(parseUsdCap("0.000001")).toBe(1);
    expect(parseUsdCap("0")).toBe(0);
    expect(parseUsdCap(undefined)).toBe(0);
    expect(parseUsdCap("")).toBe(0);
    for (const bad of ["-1", "1e3", "3,00", " 3", "3.0000001", "abc", "1000001", "0x10", "3."])
      expect(() => parseUsdCap(bad), bad).toThrow(TypeError);
  });

  it("dollars are shown to the cent, rounded up", () => {
    expect(formatUsdCents(0)).toBe("0.00");
    expect(formatUsdCents(1)).toBe("0.01");
    expect(formatUsdCents(10_000)).toBe("0.01");
    expect(formatUsdCents(10_001)).toBe("0.02");
    expect(formatUsdCents(3_000_000)).toBe("3.00");
    expect(formatUsdCents(45_123_456)).toBe("45.13");
  });
});

describe("the price table", () => {
  it("is closed: integer prices, a date and a source for every model", () => {
    const table = { models: { "claude-opus-5-5": OPUS } };
    expect(ModelPriceTableSchema.safeParse(table).success).toBe(true);
    for (const bad of [
      { ...OPUS, input: 4.5 },
      { ...OPUS, output: -1 },
      { ...OPUS, as_of: "November" },
      { ...OPUS, source: "" },
      { ...OPUS, extra: 1 },
      (({ cache_write: _w, ...rest }) => rest)(OPUS),
    ])
      expect(ModelPriceTableSchema.safeParse({ models: { m: bad } }).success).toBe(false);
  });
});

describe("the reservation of one call", () => {
  it("prices every byte the host forwards as a token at the dearest input rate, the allowance, and all of max_tokens", () => {
    const bound = reserveModelCall(OPUS, 10_000);
    expect(bound).toEqual({
      input_tokens: SPEND_LIMITS.systemAllowanceTokens + 10_000,
      output_tokens: CAMPAIGN_MODEL_LIMITS.maxTokens,
      // 26,000 tokens at 5.00 and 2,000 at 20.00 a million.
      micro_usd: 130_000 + 40_000,
    });
    // The dearest input rate, whichever it is.
    expect(reserveModelCall({ ...OPUS, cache_write: 1, input: 9_000_000 }, 0).micro_usd).toBe(144_000 + 40_000);
    expect(reserveModelCall({ ...OPUS, cache_read: 30_000_000 }, 0).micro_usd).toBe(480_000 + 40_000);
    // What a child may hand over at most in one turn does not fit the owner's cap of 3 USD: it is never sent.
    expect(reserveModelCall(OPUS, CAMPAIGN_MODEL_LIMITS.transcriptBytesMax).micro_usd).toBe(5_322_880 + 40_000);
    for (const bad of [-1, 1.5, Number.NaN]) expect(() => reserveModelCall(OPUS, bad)).toThrow(RangeError);
  });

  it("for every report inside the bound, the cost is at most the reservation (property)", () => {
    const random = seeded(47);
    for (let round = 0; round < 2_000; round++) {
      const bound = reserveModelCall(OPUS, random.int(600_000));
      const write = random.int(bound.input_tokens);
      const read = random.int(bound.input_tokens - write);
      const plain = random.int(bound.input_tokens - write - read);
      const judged = judgeModelUsage(usage(plain, random.int(bound.output_tokens), write, read), bound, OPUS);
      expect(judged.ok).toBe(true);
      if (judged.ok) expect(judged.micro_usd).toBeLessThanOrEqual(bound.micro_usd);
    }
  });
});

describe("the usage a provider reports", () => {
  const bound = reserveModelCall(OPUS, 10_000);

  it("is priced by kind, the sum rounded up once", () => {
    expect(judgeModelUsage(usage(1_000, 500, 2_000, 20_000), bound, OPUS)).toEqual({
      ok: true,
      tokens: { input: 1_000, output: 500, cache_write: 2_000, cache_read: 20_000 },
      micro_usd: 4_000 + 10_000 + 10_000 + 4_000,
    });
    // The cache fields may be absent from a report (null): no tokens of that kind.
    expect(judgeModelUsage(usage(1, 1, null, null), bound, OPUS)).toMatchObject({ ok: true, micro_usd: 4 + 20 });
  });

  it("no report, a report that is not one, and a report beyond the bound are anomalies — never a price", () => {
    expect(judgeModelUsage(null, bound, OPUS)).toEqual({ ok: false, anomaly: "missing", tokens: null });
    for (const bad of [
      usage("12", 5),
      usage(-1, 5),
      usage(1.5, 5),
      usage(1, null),
      usage(null, 5),
      usage(1, 5, -3),
      usage(1, 5, 0, "x"),
      usage(Number.MAX_SAFE_INTEGER + 2, 5),
      {},
      { input_tokens: 1 },
      "usage",
      [1, 2],
    ])
      expect(judgeModelUsage(bad as never, bound, OPUS), JSON.stringify(bad)).toEqual({
        ok: false,
        anomaly: "malformed",
        tokens: null,
      });
    // More input than every byte sent, or more output than max_tokens: the claimed numbers are kept for the operator.
    expect(judgeModelUsage(usage(bound.input_tokens + 1, 5), bound, OPUS)).toEqual({
      ok: false,
      anomaly: "over_bound",
      tokens: { input: bound.input_tokens + 1, output: 5, cache_write: 0, cache_read: 0 },
    });
    expect(judgeModelUsage(usage(10, 5, bound.input_tokens, 0), bound, OPUS)).toMatchObject({ anomaly: "over_bound" });
    expect(judgeModelUsage(usage(10, bound.output_tokens + 1), bound, OPUS)).toMatchObject({ anomaly: "over_bound" });
    expect(judgeModelUsage(usage(bound.input_tokens, bound.output_tokens), bound, OPUS).ok).toBe(true);
  });
});

describe("step C review", () => {
  const bound = reserveModelCall(OPUS, 10_000);

  it("H1: the reservation takes the dearest of EVERY input rate class of the schema — a new class cannot be left out", () => {
    // Every member of a price entry is a rate class the reservation knows, or one of the three that are not rates.
    const members = Object.keys(ModelPriceSchema.shape).sort();
    expect(members).toEqual([...MODEL_INPUT_RATES, ...MODEL_OUTPUT_RATES, "as_of", "served", "source"].sort());
    for (const dearest of MODEL_INPUT_RATES) {
      const entry = { ...OPUS, input: 1, cache_write: 1, cache_read: 1, [dearest]: 9_000_000 };
      expect(reserveModelCall(entry, 0).micro_usd, dearest).toBe(144_000 + 40_000);
    }
  });

  it("H1: a cache write with the one-hour lifetime, and any usage field without a priced class, are anomalies", () => {
    const plain = usage(10, 5, 20, 30);
    expect(judgeModelUsage({ ...plain, cache_creation_1h_tokens: 0, unpriced: [] }, bound, OPUS).ok).toBe(true);
    expect(judgeModelUsage({ ...plain, cache_creation_1h_tokens: 1 }, bound, OPUS)).toMatchObject({
      ok: false,
      anomaly: "unpriced",
      tokens: { input: 10, output: 5, cache_write: 20, cache_read: 30 },
    });
    expect(judgeModelUsage({ ...plain, unpriced: ["server_tool_use"] }, bound, OPUS)).toMatchObject({
      ok: false,
      anomaly: "unpriced",
    });
    for (const bad of [
      { cache_creation_1h_tokens: "1" },
      { cache_creation_1h_tokens: -1 },
      { unpriced: "x" },
      { unpriced: [1] },
    ])
      expect(judgeModelUsage({ ...plain, ...bad }, bound, OPUS), JSON.stringify(bad)).toMatchObject({
        ok: false,
        anomaly: "malformed",
      });
  });

  it("a rate of 0 is not a price: such a table is refused, and a reservation is never 0", () => {
    for (const rate of [...MODEL_INPUT_RATES, ...MODEL_OUTPUT_RATES])
      expect(ModelPriceTableSchema.safeParse({ models: { m: { ...OPUS, [rate]: 0 } } }).success, rate).toBe(false);
    expect(
      reserveModelCall({ ...OPUS, input: 1, cache_write: 1, cache_read: 1, output: 1 }, 0).micro_usd,
    ).toBeGreaterThan(0);
  });

  it("a tenant is shown what its Campaign cost in whole cents, rounded up — never micro-dollars, a cap or a reservation", () => {
    const counts = {
      turns: 2,
      requests: { ownership: 1, model: 1, repeats: 0, controls: 0 },
      host_verified: 0,
      ai_judged: 0,
      by_class: {},
      dropped: 0,
    };
    const shape = CampaignReportSchema.shape.model.unwrap();
    expect(shape.safeParse({ ...counts, spend: { usd_cents: 2 } }).success).toBe(true);
    expect(shape.safeParse({ ...counts, spend: { usd_cents: 2, cap_micro_usd: 3_000_000 } }).data?.spend).toEqual({
      usd_cents: 2,
    });
    expect(shape.safeParse({ ...counts, spend: { usd_cents: 0.5 } }).success).toBe(false);
    expect(usdCentsUp(0)).toBe(0);
    expect(usdCentsUp(1)).toBe(1);
    expect(usdCentsUp(10_001)).toBe(2);
    expect(modelReportSummary({ ...counts, spend: { usd_cents: 292 } })).toMatch(
      / The AI model's calls cost 2\.92 USD\.$/,
    );
    for (const [reason, text] of [
      ["spend_cap_campaign", "the operator's spending cap for one Campaign"],
      ["spend_cap_month", "the operator's spending cap for the month"],
      ["spend_cap_lifetime", "the operator's spending cap for this service"],
    ] as const)
      expect(modelReportSummary({ ...counts, spend: { usd_cents: 292 } }, reason)).toMatch(
        new RegExp(` The Campaign ended because the next call could have passed ${text}\\.$`),
      );
    expect(modelReportSummary(counts, "broker_ceiling")).toMatch(
      / The Campaign ended because the service refused further calls to the AI model until its operator restarts it\.$/,
    );
    expect(modelReportSummary({ ...counts, spend: { usd_cents: 292 } })).not.toMatch(/cap/);
  });

  it("the new ends and off reasons exist: a lifetime cap, the broker's ceiling", () => {
    for (const reason of ["spend_cap_lifetime", "broker_ceiling"]) expect(CAMPAIGN_END_REASONS).toContain(reason);
    expect(MODEL_ENGINE_OFF_REASONS).toContain("broker_ceiling");
    expect(MODEL_ENGINE_VARIABLES.lifetimeCap).toBe("AR_PROVE_SPEND_LIFETIME_USD_MAX");
    const shape = ProveOperatorStateSchema.shape.model_spend.unwrap();
    expect(Object.keys(shape.shape)).toEqual(expect.arrayContaining(["lifetime_micro_usd", "lifetime_cap_micro_usd"]));
  });
});

describe("the month and its alerts", () => {
  it("a month is a calendar month in UTC", () => {
    expect(spendMonth(new Date("2026-12-31T23:59:59.999Z"))).toBe("2026-12");
    expect(spendMonth(new Date("2027-01-01T00:00:00.000Z"))).toBe("2027-01");
    // 1 January 07:00 in Jakarta is still December in UTC.
    expect(spendMonth(new Date("2027-01-01T06:59:00+07:00"))).toBe("2026-12");
  });

  it("alerts at 50, 80 and 100 per cent of the month's cap, by integer arithmetic", () => {
    expect(spendAlertLevel(0, 45_000_000)).toBe(0);
    expect(spendAlertLevel(22_499_999, 45_000_000)).toBe(0);
    expect(spendAlertLevel(22_500_000, 45_000_000)).toBe(50);
    expect(spendAlertLevel(35_999_999, 45_000_000)).toBe(50);
    expect(spendAlertLevel(36_000_000, 45_000_000)).toBe(80);
    expect(spendAlertLevel(44_999_999, 45_000_000)).toBe(80);
    expect(spendAlertLevel(45_000_000, 45_000_000)).toBe(100);
    expect(spendAlertLevel(1, 3)).toBe(0);
    expect(spendAlertLevel(2, 3)).toBe(50);
    expect(spendAlertLevel(0, 0)).toBe(0);
  });
});

describe("what the operator is shown", () => {
  it("the reasons the model engine is off name each missing spend control", () => {
    for (const reason of [
      "price_missing",
      "price_stale",
      "spend_cap_unset",
      "spend_cap_order",
      "model_disabled",
      "spend_anomaly",
      "evaluation_only",
    ])
      expect(MODEL_ENGINE_OFF_REASONS).toContain(reason);
    expect(MODEL_ENGINE_OFF_REASONS).not.toContain("spend_controls_not_built");
  });

  it("the operator's state carries the month's spend in micro-dollars, the caps, the price date and the switch", () => {
    const spend = {
      lifetime_micro_usd: 1_080_000,
      lifetime_cap_micro_usd: 50_000_000,
      month: "2026-12",
      month_micro_usd: 1_080_000,
      unsettled_micro_usd: 170_000,
      month_cap_micro_usd: 45_000_000,
      campaign_cap_micro_usd: 3_000_000,
      price_as_of: "2026-11-03",
      alert_level: 0,
      model_disabled: false,
      model_disabled_at: null,
      organizations: [{ organization_id: "org_0123456789abcdef01234567", micro_usd: 1_080_000 }],
    };
    const shape = ProveOperatorStateSchema.shape.model_spend.unwrap();
    expect(shape.safeParse(spend).success).toBe(true);
    expect(shape.safeParse({ ...spend, month_micro_usd: 1.5 }).success).toBe(false);
    expect(shape.safeParse({ ...spend, month_micro_usd: -1 }).success).toBe(false);
    expect(shape.safeParse({ ...spend, alert_level: 60 }).success).toBe(false);
    expect(shape.safeParse({ ...spend, month: "December" }).success).toBe(false);
  });
});
