// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { CAMPAIGN_MODEL_LIMITS } from "./campaign-model.ts";
import { deepFreeze } from "./shared.ts";

// What a model Campaign costs (slice 15b, step C; ticket §7). Money is an integer of micro-dollars everywhere: no
// float takes part in any sum. A price is an integer of micro-dollars per million tokens, read from a dated table —
// never inferred. Every rounding is up, against us.
//
// Before each model call the host reserves the worst case of that call (`reserveModelCall`): every byte it forwards
// counted as one token (a token covers at least one byte) plus a fixed allowance for the system prompt and the
// tools, at the dearest input rate of the model's entry; and the whole of `max_tokens` at the output rate. After the
// call the provider's usage report is judged (`judgeModelUsage`): priced when it is one and inside the bound, an
// anomaly otherwise — and an anomaly is never priced: the call stays charged at its reservation (D-180).

/** Micro-dollars in a dollar, and tokens in the unit a price is given for. */
export const MICRO_USD = 1_000_000;

export const SPEND_LIMITS = deepFreeze({
  /**
   * Input tokens allowed for what the broker adds to every call: the system prompt, the three tools and the
   * provider's own framing of them. A test holds the bytes of the first two under half of it.
   */
  systemAllowanceTokens: 16_000,
  /** Days a price entry may be old. An older table prices nothing: the model engine stays off. */
  priceMaxAgeDays: 90,
  /** Per cent of the month's cap at which the operator is alerted. */
  alertLevels: [50, 80, 100],
  /** The largest cap that can be configured, in dollars. */
  capUsdMax: 1_000_000,
  /** Organizations listed in the operator's view of a month. */
  organizationsMax: 100,
} as const);

/** A rate is above 0: a price of nothing is not a price (step C review). */
const price = () => z.int().min(1).max(1_000_000_000);

/**
 * Every rate class of a price entry, by what it prices. The reservation takes the DEAREST input class for every
 * input token: a class added to the schema must be added here (a test compares the two), so that it cannot be left
 * out of the maximum. `cache_write` is the FIVE-MINUTE write — the only lifetime the host asks for; a one-hour write
 * in a usage report is an anomaly, not a price.
 */
export const MODEL_INPUT_RATES = ["input", "cache_write", "cache_read"] as const;
/** Output, thinking included (it is billed as output). */
export const MODEL_OUTPUT_RATES = ["output"] as const;
const DATE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;

/** One model's prices: micro-dollars per million tokens, by kind, with the date they were read and where from. */
export const ModelPriceSchema = z.strictObject({
  input: price(),
  output: price(),
  cache_read: price(),
  cache_write: price(),
  as_of: z.string().regex(DATE),
  source: z.string().min(1).max(300),
  /** Served model ids accepted for this model (D-174): the id itself always is. */
  served: z.array(z.string().min(1).max(128)).max(8).optional(),
});
export type ModelPrice = z.infer<typeof ModelPriceSchema>;

export const ModelPriceTableSchema = z.strictObject({
  models: z.record(z.string().min(1).max(128), ModelPriceSchema),
});
export type ModelPriceTable = z.infer<typeof ModelPriceTableSchema>;

const count = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

/** `numerator` millionths of a micro-dollar, as whole micro-dollars: up. */
function roundedUp(numerator: number): number {
  if (!count(numerator)) throw new RangeError("A cost is outside what can be counted exactly.");
  return Math.ceil(numerator / MICRO_USD);
}

/** The cost of `tokens` at `perMillion` micro-dollars a million tokens, in micro-dollars, rounded up. */
export function microUsdOfTokens(tokens: number, perMillion: number): number {
  if (!count(tokens) || !count(perMillion)) throw new RangeError("Tokens and prices are non-negative integers.");
  return roundedUp(tokens * perMillion);
}

/** The worst case of one model call: its token bounds and what is reserved for it. */
export interface ModelCallBound {
  input_tokens: number;
  output_tokens: number;
  micro_usd: number;
}

/**
 * What is reserved before a call that forwards `forwardedBytes` bytes of messages: the allowance and one token a
 * byte at the dearest input rate, and all of `max_tokens` at the output rate.
 */
export function reserveModelCall(entry: ModelPrice, forwardedBytes: number): ModelCallBound {
  if (!count(forwardedBytes)) throw new RangeError("The bytes forwarded are a non-negative integer.");
  const input = SPEND_LIMITS.systemAllowanceTokens + forwardedBytes;
  const output = CAMPAIGN_MODEL_LIMITS.maxTokens;
  const dearest = Math.max(...MODEL_INPUT_RATES.map((rate) => entry[rate]));
  // At least one micro-dollar: a reservation of nothing is never admitted.
  const micro = Math.max(1, roundedUp(input * dearest + output * entry.output));
  return { input_tokens: input, output_tokens: output, micro_usd: micro };
}

export interface ModelTokens {
  input: number;
  output: number;
  cache_write: number;
  cache_read: number;
}

export type JudgedUsage =
  | { ok: true; tokens: ModelTokens; micro_usd: number }
  /**
   * `missing`: no report. `malformed`: not four non-negative integers. `over_bound`: more input than was sent, or
   * more output than `max_tokens` — the claimed numbers are kept for the operator. `unpriced`: a cache write with
   * the one-hour lifetime, or a usage field the broker could not map to a priced class.
   */
  | { ok: false; anomaly: "missing" | "malformed" | "over_bound" | "unpriced"; tokens: ModelTokens | null };

/**
 * Judges the usage a provider reported for a call reserved as `bound`. A cache field may be absent (null): no tokens
 * of that kind. The cost of a report inside the bound is at most the reservation.
 */
export function judgeModelUsage(usage: unknown, bound: ModelCallBound, entry: ModelPrice): JudgedUsage {
  if (usage === null || usage === undefined) return { ok: false, anomaly: "missing", tokens: null };
  if (typeof usage !== "object" || Array.isArray(usage)) return { ok: false, anomaly: "malformed", tokens: null };
  const read = usage as Record<string, unknown>;
  const input = read.input_tokens;
  const output = read.output_tokens;
  const write = read.cache_creation_input_tokens ?? 0;
  const cached = read.cache_read_input_tokens ?? 0;
  if (!count(input) || !count(output) || !count(write) || !count(cached)) {
    return { ok: false, anomaly: "malformed", tokens: null };
  }
  const hour = read.cache_creation_1h_tokens ?? 0;
  const unpriced = read.unpriced ?? [];
  if (!count(hour) || !Array.isArray(unpriced) || unpriced.some((name) => typeof name !== "string")) {
    return { ok: false, anomaly: "malformed", tokens: null };
  }
  const tokens: ModelTokens = { input, output, cache_write: write, cache_read: cached };
  if (hour > 0 || unpriced.length > 0) return { ok: false, anomaly: "unpriced", tokens };
  const sent = input + write + cached;
  if (!count(sent) || sent > bound.input_tokens || output > bound.output_tokens) {
    return { ok: false, anomaly: "over_bound", tokens };
  }
  return {
    ok: true,
    tokens,
    micro_usd: roundedUp(
      input * entry.input + write * entry.cache_write + cached * entry.cache_read + output * entry.output,
    ),
  };
}

const CAP = /^(\d{1,7})(?:\.(\d{1,6}))?$/;

/**
 * A cap in dollars as a variable holds it (`3`, `3.00`, `45.5`), in micro-dollars — read digit by digit, without a
 * float. Unset or empty: 0, which spends nothing. Anything else throws a TypeError.
 */
export function parseUsdCap(text: string | undefined): number {
  if (text === undefined || text === "") return 0;
  const match = CAP.exec(text);
  const whole = match === null ? Number.NaN : Number(match[1]);
  if (match === null || !(whole <= SPEND_LIMITS.capUsdMax)) {
    throw new TypeError("A spending cap is an amount in dollars with at most six decimals.");
  }
  return whole * MICRO_USD + Number((match[2] ?? "").padEnd(6, "0"));
}

/** Micro-dollars as dollars to the cent, rounded up: `1.08`. */
export function formatUsdCents(microUsd: number): string {
  if (!count(microUsd)) throw new RangeError("An amount is a non-negative integer of micro-dollars.");
  const cents = Math.ceil(microUsd / 10_000);
  return `${Math.floor(cents / 100)}.${String(cents % 100).padStart(2, "0")}`;
}

/** Micro-dollars as whole cents, rounded up: what a tenant is shown. */
export function usdCentsUp(microUsd: number): number {
  if (!count(microUsd)) throw new RangeError("An amount is a non-negative integer of micro-dollars.");
  return Math.ceil(microUsd / 10_000);
}

/** The calendar month, in UTC, that a moment belongs to: `2026-12`. */
export function spendMonth(at: Date): string {
  return at.toISOString().slice(0, 7);
}

/** The highest alert level the month's spend has reached: 0, 50, 80 or 100 per cent of the cap. */
export function spendAlertLevel(monthMicroUsd: number, capMicroUsd: number): 0 | 50 | 80 | 100 {
  if (!(capMicroUsd > 0)) return 0;
  // BigInt(...) calls, not literals: the Console compiles this file for a target without BigInt literals.
  const spent = BigInt(monthMicroUsd) * BigInt(100);
  const cap = BigInt(capMicroUsd);
  if (spent >= cap * BigInt(100)) return 100;
  if (spent >= cap * BigInt(80)) return 80;
  return spent >= cap * BigInt(50) ? 50 : 0;
}
