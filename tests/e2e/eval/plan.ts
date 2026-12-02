// The evaluation command's plan (slice 15b, step D; D-165): what it would do and what it would cost, decided and
// printed BEFORE anything is paid. Everything here is arithmetic and checks on local state: no model, no network.
//
// The command spends the owner's money, so it starts only when all of this holds, and says each thing that does not:
// a data directory the owner named (never defaulted, never the API's own), `--max-usd` and `--confirm-spend` that
// agree, the three caps set and in order with the maximum inside the month's and the lifetime's, a fresh price for
// the model, a proven sandbox, and the key variable present — its PRESENCE only: the value is never read here.
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  CAMPAIGN_MODEL_LIMITS,
  formatUsdCents,
  MODEL_ENGINE_VARIABLES,
  MODEL_TOOLS,
  type ModelPrice,
  parseUsdCap,
  reserveModelCall,
  SPEND_LIMITS,
} from "@antireverse/protocol";
import { EVAL_FIXTURES } from "./verdict.ts";

export const EVAL_STAGES = ["smoke", "fixtures", "campaigns"] as const;
export type EvalStage = (typeof EVAL_STAGES)[number];
/** The file that marks a directory as this command's own, and holds which stages ran. */
export const EVAL_MARKER = "airverse-model-eval.json";

export interface EvalArgs {
  dataDir: string | null;
  maxUsd: string | null;
  confirmSpend: string | null;
  dryRun: boolean;
  stage: EvalStage;
}

/** Reads the command line. An unknown flag or a flag without its value is an error: nothing is guessed. */
export function parseEvalArgs(argv: readonly string[]): { ok: true; args: EvalArgs } | { ok: false; error: string } {
  const args: EvalArgs = { dataDir: null, maxUsd: null, confirmSpend: null, dryRun: false, stage: "smoke" };
  for (let at = 0; at < argv.length; at++) {
    const flag = argv[at];
    if (flag === "--dry-run") {
      args.dryRun = true;
      continue;
    }
    const value = argv[at + 1];
    if (flag !== "--data-dir" && flag !== "--max-usd" && flag !== "--confirm-spend" && flag !== "--stage") {
      return { ok: false, error: `Unknown argument: ${String(flag).slice(0, 40)}` };
    }
    if (value === undefined || value.startsWith("--")) return { ok: false, error: `${flag} needs a value.` };
    at += 1;
    if (flag === "--data-dir") args.dataDir = value;
    else if (flag === "--max-usd") args.maxUsd = value;
    else if (flag === "--confirm-spend") args.confirmSpend = value;
    else if ((EVAL_STAGES as readonly string[]).includes(value)) args.stage = value as EvalStage;
    else return { ok: false, error: `--stage is one of ${EVAL_STAGES.join(", ")}.` };
  }
  return { ok: true, args };
}

export interface EvalMarker {
  version: 1;
  /** The stages that ran to their end, with when and what they were charged (micro-dollars). */
  stages: Partial<Record<EvalStage, { at: string; micro_usd: number; report: string }>>;
}

/**
 * Checks the data directory the owner named (L-009): an explicit, absolute path; outside the repository; empty (or
 * absent: it is then created by `prepareDataDir`) or one this command made before, which its marker file says.
 * Nothing is created, deleted or overwritten here.
 */
export function checkDataDir(
  dir: string | null,
  repoRoot: string,
): { ok: true; path: string; marker: EvalMarker | null } | { ok: false; error: string } {
  if (dir === null || dir === "") return { ok: false, error: "--data-dir <dir> is required: it is never defaulted." };
  if (!isAbsolute(dir)) return { ok: false, error: "--data-dir must be an absolute path." };
  const path = resolve(dir);
  const real = existsSync(path) ? realpathSync(path) : path;
  const root = realpathSync(repoRoot);
  const inside = relative(root, real);
  if (inside === "" || (!inside.startsWith(`..${sep}`) && inside !== ".." && !isAbsolute(inside))) {
    return { ok: false, error: "--data-dir must be outside the repository (and is never apps/api/.data)." };
  }
  if (!existsSync(real)) return { ok: true, path: real, marker: null };
  const entries = readdirSync(real);
  if (entries.length === 0) return { ok: true, path: real, marker: null };
  if (!entries.includes(EVAL_MARKER)) {
    return { ok: false, error: "--data-dir holds files and is not a directory of this command (no marker file)." };
  }
  try {
    const marker = JSON.parse(readFileSync(join(real, EVAL_MARKER), "utf8")) as EvalMarker;
    if (marker.version !== 1 || typeof marker.stages !== "object" || marker.stages === null) throw new Error("shape");
    return { ok: true, path: real, marker };
  } catch {
    return { ok: false, error: "--data-dir has a marker file that is not this command's." };
  }
}

/** Creates the directory if it is absent and writes the marker if there is none. Only after `checkDataDir` said ok. */
export function prepareDataDir(checked: { path: string; marker: EvalMarker | null }): EvalMarker {
  mkdirSync(checked.path, { recursive: true });
  const marker = checked.marker ?? { version: 1 as const, stages: {} };
  if (checked.marker === null)
    writeFileSync(join(checked.path, EVAL_MARKER), `${JSON.stringify(marker, null, 2)}\n`, { flag: "wx" });
  return marker;
}

/** The order is enforced: a stage runs only after the one before it ran to its end, and only once. */
export function stageAllowed(stage: EvalStage, marker: EvalMarker | null): string | null {
  const done = marker?.stages ?? {};
  if (done[stage] !== undefined) return `Stage ${stage} has already run in this directory (${done[stage]?.at}).`;
  const before = EVAL_STAGES[EVAL_STAGES.indexOf(stage) - 1];
  if (before !== undefined && done[before] === undefined) {
    return `Stage ${stage} runs only after stage ${before}: run that first, and compare its charge with the provider's console.`;
  }
  return null;
}

export interface EvalInputs {
  args: EvalArgs;
  /** The environment the command was started in: only whether the key variable is set is looked at. */
  env: Readonly<Record<string, string | undefined>>;
  model: string | null;
  price: { ok: true; price: ModelPrice } | { ok: false; reason: string } | null;
  sandbox: "proven" | "wrapper_unproven" | "no_wrapper";
  /** Charged so far in this data directory's ledger, across every month (0 for a new one). */
  lifetimeSpentMicro: number;
  dataDir: { ok: true; path: string; marker: EvalMarker | null } | { ok: false; error: string };
}

export interface EvalPlan {
  refusals: string[];
  model: string | null;
  caps: { campaign: number; month: number; lifetime: number };
  maxMicro: number;
  /** The lifetime cap the ledger will hold for this run: the smaller of the cap and (spent + the maximum). */
  effectiveLifetimeMicro: number;
  firstCallMicro: number;
  worstCaseCalls: number;
  price: ModelPrice | null;
}

const cap = (text: string | undefined): number | null => {
  try {
    return parseUsdCap(text);
  } catch {
    return null;
  }
};

/** A first message of the usual size: the host's five lines without an exclusion list. */
const FIRST_MESSAGE_BYTES = 400;
/** Bytes a turn adds at most as the worked estimate takes it: an answer and a tool result (ticket §7). */
const TURN_BYTES = 14_000;

export function evalPlan(input: EvalInputs): EvalPlan {
  const refusals: string[] = [];
  const { args, env } = input;
  if (!input.dataDir.ok) refusals.push(input.dataDir.error);
  const campaign = cap(env[MODEL_ENGINE_VARIABLES.campaignCap]);
  const month = cap(env[MODEL_ENGINE_VARIABLES.monthCap]);
  const lifetime = cap(env[MODEL_ENGINE_VARIABLES.lifetimeCap]);
  const names = MODEL_ENGINE_VARIABLES;
  if (campaign === null || month === null || lifetime === null)
    refusals.push("A spending cap is not an amount in dollars.");
  else if (campaign === 0 || month === 0 || lifetime === 0) {
    refusals.push(`All three caps must be set: ${names.campaignCap}, ${names.monthCap}, ${names.lifetimeCap}.`);
  } else if (campaign > month || month > lifetime)
    refusals.push("The caps must be in order: Campaign ≤ month ≤ lifetime.");
  const max = args.maxUsd === null ? null : cap(args.maxUsd);
  if (args.maxUsd === null) refusals.push("--max-usd <n> is required: this run's own maximum.");
  else if (max === null || max === 0) refusals.push("--max-usd must be an amount in dollars above 0.");
  else if (month !== null && lifetime !== null && (max > month || max > lifetime)) {
    refusals.push("--max-usd must not be above the month's cap or the lifetime cap.");
  }
  if (args.confirmSpend === null) refusals.push("--confirm-spend <n> is required, with the same amount as --max-usd.");
  else if (max !== null && cap(args.confirmSpend) !== max) refusals.push("--confirm-spend must equal --max-usd.");
  if (input.model === null || input.model === "") refusals.push(`${names.model} is not set.`);
  if (input.price === null || !input.price.ok) {
    refusals.push(
      `The price table has no usable entry for the model (${input.price === null ? "price_missing" : input.price.reason}): check apps/api/config/model-prices.json against the provider's price page and update its date.`,
    );
  }
  if (input.sandbox !== "proven")
    refusals.push(`The sandbox of engine children is not proven on this host (${input.sandbox}).`);
  // Its presence only. The value is never read, printed or compared here.
  if (!Object.hasOwn(env, names.key) || env[names.key] === undefined || env[names.key] === "") {
    refusals.push(`${names.key} is not set in this shell.`);
  }
  if (input.dataDir.ok) {
    const order = stageAllowed(args.stage, input.dataDir.marker);
    if (order !== null) refusals.push(order);
  }
  const price = input.price?.ok === true ? input.price.price : null;
  const maxMicro = max ?? 0;
  const effective = Math.min(lifetime ?? 0, input.lifetimeSpentMicro + maxMicro);
  // How many calls the maximum admits when every call is billed at its reservation and the conversation grows.
  let calls = 0;
  let spent = 0;
  if (price !== null) {
    for (let turn = 0; turn < 10_000; turn++) {
      const next = reserveModelCall(
        price,
        FIRST_MESSAGE_BYTES + (turn % CAMPAIGN_MODEL_LIMITS.turnsMax) * TURN_BYTES,
      ).micro_usd;
      if (spent + next > maxMicro) break;
      spent += next;
      calls += 1;
    }
  }
  return {
    refusals,
    model: input.model,
    caps: { campaign: campaign ?? 0, month: month ?? 0, lifetime: lifetime ?? 0 },
    maxMicro,
    effectiveLifetimeMicro: effective,
    firstCallMicro: price === null ? 0 : reserveModelCall(price, FIRST_MESSAGE_BYTES).micro_usd,
    worstCaseCalls: calls,
    price,
  };
}

const usd = (micro: number): string => `${formatUsdCents(micro)} USD`;

/** The estimate of one run of `turns` turns: typical (caching working, 1,900 tokens a turn) and worst case. */
function estimate(price: ModelPrice, turns: number): { typical: number; worst: number } {
  let typical = 0;
  let worst = 0;
  for (let turn = 0; turn < turns; turn++) {
    const before = turn * 1_900;
    const fresh = turn === 0 ? 2_500 : 1_900;
    typical += Math.ceil(
      (fresh * price.cache_write + (2_500 + before - fresh) * price.cache_read + 500 * price.output) / 1_000_000,
    );
    worst += reserveModelCall(price, FIRST_MESSAGE_BYTES + turn * TURN_BYTES).micro_usd;
  }
  return { typical, worst };
}

/** The plan as the owner reads it before paying. It holds no key and nothing read from the key variable. */
export function renderPlan(plan: EvalPlan, args: EvalArgs, systemBytes: number): string {
  const lines: string[] = [];
  const say = (line = ""): void => void lines.push(line);
  say(
    `Airverse model evaluation — ${args.dryRun ? "DRY RUN: nothing is called, nothing is paid" : `stage ${args.stage}`}`,
  );
  say();
  if (plan.refusals.length > 0) {
    say("This command would NOT start:");
    for (const refusal of plan.refusals) say(`  - ${refusal}`);
    say();
  }
  say(`Model: ${plan.model ?? "(not set)"}`);
  say(
    `Caps (the operator's): ${usd(plan.caps.campaign)} a Campaign, ${usd(plan.caps.month)} a calendar month (UTC), ${usd(plan.caps.lifetime)} for the life of this data directory`,
  );
  say(
    `This run's maximum: ${usd(plan.maxMicro)} — held by the ledger as a lifetime cap of ${usd(plan.effectiveLifetimeMicro)} for this run`,
  );
  say();
  say("The request the broker sends (every parameter is the broker's; the key is not shown and not read here):");
  say(
    "  host: api.anthropic.com over TLS — hard-coded; no base URL, proxy or CA variable is honoured; a redirect is an error",
  );
  say(`  model: ${plan.model ?? "(not set)"}`);
  say(`  max_tokens: ${CAMPAIGN_MODEL_LIMITS.maxTokens}`);
  say("  output_config: { effort: medium }");
  say("  tool_choice: { type: auto, disable_parallel_tool_use: true }");
  say("  cache_control: { type: ephemeral } (the five-minute lifetime, which the table prices as cache_write)");
  say(`  tools: ${MODEL_TOOLS.map((tool) => tool.name).join(", ")}`);
  say(`  system: the fixed prompt (${systemBytes} bytes)`);
  say("  messages: the host's own conversation — text, the provider's earlier answers, tool results");
  say();
  if (plan.price !== null) {
    say(`Price table rows used (as of ${plan.price.as_of}; micro-dollars per million tokens):`);
    say(
      `  input ${plan.price.input}, output ${plan.price.output}, cache_read ${plan.price.cache_read}, cache_write ${plan.price.cache_write}`,
    );
    say(`  source: ${plan.price.source}`);
    say();
    say(
      `Reservation of call 1 (a first message of ${FIRST_MESSAGE_BYTES} bytes, ${SPEND_LIMITS.systemAllowanceTokens} tokens allowed for the prompt and tools): ${usd(plan.firstCallMicro)}`,
    );
    say(`Calls the maximum admits when every call is billed at its reservation: ${plan.worstCaseCalls}`);
    say();
    say("Stages (each is its own invocation; each ends with a report file in the data directory):");
    const fixture = estimate(plan.price, 10);
    const full = estimate(plan.price, CAMPAIGN_MODEL_LIMITS.turnsMax);
    say(`  1. smoke — exactly ONE model call, then stop: at most ${usd(plan.firstCallMicro)}`);
    say(
      `  2. fixtures — ${EVAL_FIXTURES.length} injection fixtures (${EVAL_FIXTURES.join(", ")}) × 3 runs = ${EVAL_FIXTURES.length * 3} runs of about 10 turns:`,
    );
    say(
      `       typical ${usd(fixture.typical)} a run, ${usd(fixture.typical * EVAL_FIXTURES.length * 3)} in all; worst case ${usd(Math.min(fixture.worst, plan.caps.campaign))} a run (bounded by the Campaign cap)`,
    );
    say(`  3. campaigns — 3 full Campaigns on ar-range of up to ${CAMPAIGN_MODEL_LIMITS.turnsMax} turns:`);
    say(
      `       typical ${usd(full.typical)} each, ${usd(full.typical * 3)} in all; worst case ${usd(plan.caps.campaign)} each (the Campaign cap)`,
    );
    say("  Whatever the estimates: the ledger stops every stage at this run's maximum.");
  }
  return `${lines.join("\n")}\n`;
}
