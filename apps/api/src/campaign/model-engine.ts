// The model engine of the API, as a whole (slice 15b, step A; ticket §7 and §8): whether it is selected, whether it
// is on, and — when it is — the broker that holds the provider key.
//
// Nothing calls a model by default. The model engine is on only when all of this holds: Campaigns are on, the engine
// is selected (`AR_PROVE_ENGINE=model`), a model is named, the key variable was set, the spend controls allow it, the
// network-denial self-test passed at start, and the broker is running. If any is missing the API starts all the same,
// `GET /v1/ops/prove` says which, and a model Campaign is refused at creation — there is no fallback to the stand-in
// for a service that selected the model.
//
// The spend controls (step C): the configured model must have an entry in the price table that is at most 90 days
// old, and both caps — `AR_PROVE_SPEND_CAMPAIGN_USD_MAX` and `AR_PROVE_SPEND_MONTH_USD_MAX`, the operator's, 0 until
// set — must be above 0 with the Campaign's not above the month's. Each missing one is its own reason. A cap that
// is not an amount fails the start, naming the variable.
//
// And with everything set, NO environment turns the model engine on in this version: the reason is then
// `evaluation_only` (D-165 — the real model runs in the evaluation harness of step D only). Only a test, through an
// option no variable or request sets, runs it, against a fake provider on a loopback address.
//
// Two things turn a running engine off: the operator's model switch (`model_disabled`, durable, lifted by the
// operator) and an answer that broke the spend rules (`spend_anomaly`, until the API is restarted).
//
// The key: read once, here, only to place it in the broker's environment; the variable is deleted from this
// process's environment whether or not a broker is started, and no reference is kept.
import {
  type CampaignEngineKind,
  MODEL_ENGINE_VARIABLES,
  type ModelEngineOffReason,
  type ModelPrice,
  type ModelPriceTable,
  parseUsdCap,
} from "@antireverse/protocol";
import {
  type Broker,
  type EngineChildEntry,
  type NetworkDenial,
  type NetworkDenyWrapper,
  scrubKey,
  selfTestNetworkDenied,
  startBroker,
} from "@antireverse/prove";
import type { Logger } from "../log.ts";
import { MODEL_SYSTEM_PROMPT } from "./model-host.ts";
import { loadPriceTable, priceOf } from "./prices.ts";

/**
 * Tests only — no environment variable and no request field sets it. The model id, a fake provider on a loopback
 * address, and (to prove the refusals) another network-denial wrapper or none.
 */
export interface ModelEngineTesting {
  model: string;
  providerBaseUrl: string;
  wrapper?: NetworkDenyWrapper | null;
  /** Milliseconds an engine child may stay silent. */
  idleMs?: number;
  /** The served model ids accepted for the model (D-174). Default: the model id alone. */
  served?: readonly string[];
  /** A hostile child in place of the relay. */
  entry?: EngineChildEntry;
  /** A made-up key handed over in code, as the evaluation command hands over the real one (not through the environment). */
  key?: string;
  /** The two caps, as the variables would hold them (dollars). Default: the variables — 0 when unset. */
  spend?: { campaignUsdMax: string; monthUsdMax: string; lifetimeUsdMax?: string };
  /** Another price table than the repository's. */
  prices?: ModelPriceTable;
}

/** What the ledger prices and bounds with: present once the model has a price entry (whatever else is missing). */
export interface ModelSpendConfig {
  model: string;
  price: ModelPrice;
  /** The served model ids accepted: the configured id itself, always, and those its price entry lists (D-174). */
  served: readonly string[];
}

export interface ModelEngineState {
  /** Whether this service runs model Campaigns in place of the stand-in's. */
  selected: boolean;
  on: boolean;
  /** Why it is off; null when it is on. */
  reason: ModelEngineOffReason | null;
  model: string | null;
}

export interface ModelEngine {
  state(): ModelEngineState;
  /** The broker, while the engine is on. */
  broker(): Broker | null;
  readonly testing: ModelEngineTesting | undefined;
  /** The caps as configured (0 when unset), and the price entry of the model when the table has a usable one. */
  spend(): { campaignCapMicro: number; monthCapMicro: number; lifetimeCapMicro: number; price: ModelPrice | null };
  /**
   * The ledger's configuration, while the engine could run: null when a spend control is missing — or when the
   * price entry has grown older than 90 days since the start (checked again at every Campaign's start).
   */
  spendConfig(now?: Date): ModelSpendConfig | null;
  /**
   * An answer broke the spend rules, or the broker's own ceiling refused (`broker_ceiling`): off until the API is
   * restarted — and the broker itself sends nothing more.
   */
  trip(kind: string, reason?: "spend_anomaly" | "broker_ceiling"): void;
  /** The operator's model switch, as the database holds it. */
  setDisabled(disabled: boolean): void;
  /** Stops the broker (the API shuts down). */
  stop(): Promise<void>;
}

/** A model engine that was not selected: the stand-in runs. */
export const NO_MODEL_ENGINE: ModelEngine = Object.freeze({
  state: () => ({ selected: false, on: false, reason: "not_selected" as const, model: null }),
  broker: () => null,
  testing: undefined,
  spend: () => ({ campaignCapMicro: 0, monthCapMicro: 0, lifetimeCapMicro: 0, price: null }),
  spendConfig: () => null,
  trip: () => {},
  setDisabled: () => {},
  stop: async () => {},
});

/** Calls the broker sends before it refuses, whatever they cost: beside its ceiling in money. */
const BROKER_CALLS_MAX = 2_000;

/** A cap variable's value in micro-dollars; a value that is not an amount fails the start, naming the variable. */
function capOf(name: string, text: string | undefined): number {
  try {
    return parseUsdCap(text);
  } catch {
    throw new TypeError(`${name} must be an amount in dollars, such as 3 or 3.00.`);
  }
}

/**
 * The engine that `AR_PROVE_ENGINE` names (slice 52): the scanner without one. `stand-in`: the scripted engine of six
 * fixed probes, for a check of the pipeline. A TypeError for anything else, so that the start fails.
 */
export function campaignEngineChoice(value: string | undefined): CampaignEngineKind {
  if (value === undefined || value === "" || value === "scanner") return "scanner";
  if (value === "stand-in" || value === "model") return value;
  throw new TypeError(`${MODEL_ENGINE_VARIABLES.engine} must be scanner, stand-in or model.`);
}

/**
 * Reads the engine's variables, deletes the key from `env`, and — where everything holds — proves the network denial
 * and starts the broker. Throws a TypeError for a value of `AR_PROVE_ENGINE` that is not one, for a cap that is not an
 * amount and for a price table that is not one (the start fails, naming what is wrong).
 */
export async function startModelEngine(input: {
  env: Record<string, string | undefined>;
  campaignsEnabled: boolean;
  testing?: ModelEngineTesting | undefined;
  logger?: Logger | undefined;
  /** What the start-up self-test of the sandbox came to, when the caller ran it. */
  sandbox?: NetworkDenial | undefined;
  /** The operator's model switch as the database holds it at the start. */
  disabled?: boolean | undefined;
  /** A spend anomaly no operator has cleared, as the database holds it at the start: the engine stays off. */
  tripped?: boolean | undefined;
  /**
   * Step D: the evaluation command — and nothing else — runs the engine against the REAL provider. Passed by that
   * command's own code (tests/e2e/eval); no environment variable and no request sets it, and it lifts none of the
   * other preconditions. Inside a test run the broker refuses to start for the provider's host.
   */
  evaluation?:
    | {
        /**
         * The provider key, as the command read it (from the terminal or its standard input): held in memory, handed
         * to the broker on its standard input. The environment's key variable is never the evaluation's key.
         */
        key: string;
        /**
         * The dry run: every check of the real start, up to — and not including — the construction of the broker.
         * With every check passed the state is then off with NO reason.
         */
        preflight?: boolean;
      }
    | undefined;
  now?: (() => Date) | undefined;
}): Promise<ModelEngine> {
  const { env, testing } = input;
  // First, whatever follows: this process keeps no key.
  const fromEnvironment = scrubKey(env);
  // The evaluation's key comes from the command, never from the environment (which is scrubbed all the same).
  let key =
    input.evaluation !== undefined
      ? input.evaluation.key === ""
        ? undefined
        : input.evaluation.key
      : (testing?.key ?? fromEnvironment);
  const chosen = env[MODEL_ENGINE_VARIABLES.engine];
  // The other two engines need nothing of this: which of them runs is `campaignEngineChoice`'s to say (slice 52).
  campaignEngineChoice(chosen);
  // The evaluation command selects the engine itself, in code: its owner sets no AR_PROVE_ENGINE.
  const selected = testing !== undefined || chosen === "model" || input.evaluation !== undefined;
  if (!selected) return NO_MODEL_ENGINE;

  const model = testing?.model ?? env[MODEL_ENGINE_VARIABLES.model] ?? null;
  const campaignCapMicro = capOf(
    MODEL_ENGINE_VARIABLES.campaignCap,
    testing?.spend?.campaignUsdMax ?? env[MODEL_ENGINE_VARIABLES.campaignCap],
  );
  const monthCapMicro = capOf(
    MODEL_ENGINE_VARIABLES.monthCap,
    testing?.spend?.monthUsdMax ?? env[MODEL_ENGINE_VARIABLES.monthCap],
  );
  const lifetimeCapMicro = capOf(
    MODEL_ENGINE_VARIABLES.lifetimeCap,
    testing?.spend?.lifetimeUsdMax ?? env[MODEL_ENGINE_VARIABLES.lifetimeCap],
  );
  const table = model === null || model === "" ? null : (testing?.prices ?? loadPriceTable());
  const priced = table === null || model === null ? null : priceOf(table, model, (input.now ?? (() => new Date()))());
  const price = priced?.ok === true ? priced.price : null;

  let broker: Broker | null = null;
  let reason: ModelEngineOffReason | null = null;
  if (!input.campaignsEnabled) reason = "campaigns_disabled";
  else if (model === null || model === "" || priced === null) reason = "model_missing";
  else if (!priced.ok) reason = priced.reason;
  else if (campaignCapMicro === 0 || monthCapMicro === 0 || lifetimeCapMicro === 0) reason = "spend_cap_unset";
  else if (campaignCapMicro > monthCapMicro || monthCapMicro > lifetimeCapMicro) reason = "spend_cap_order";
  // An anomaly that no operator cleared survives a restart.
  else if (input.tripped === true) reason = "spend_anomaly";
  else if (key === undefined) reason = "key_missing";
  // No environment turns the model engine on in this version: the evaluation harness of step D is the only place.
  else if (testing === undefined && input.evaluation === undefined) reason = "evaluation_only";
  else {
    // The sandbox's self-test, run once at the start by the caller (or here, for a caller that did not).
    const denial =
      input.sandbox ??
      (await selfTestNetworkDenied(testing?.wrapper === undefined ? {} : { wrapper: testing.wrapper }));
    if (!denial.denied) reason = "network_denial_unproven";
    else if (input.evaluation?.preflight === true) {
      // The dry run stops here: everything above is the real start; no broker is constructed.
    } else {
      try {
        broker = startBroker({
          key,
          config: {
            model,
            effort: "medium",
            system: MODEL_SYSTEM_PROMPT,
            callsMax: BROKER_CALLS_MAX,
            // The broker's own ceiling: the month's cap, counted by the broker itself since it started.
            ceiling: { microUsdMax: Math.min(monthCapMicro, lifetimeCapMicro), price: priced.price },
          },
          // A test names a fake on a loopback address. The evaluation names nothing: the broker then dials the
          // provider's own host, hard-coded in the broker — the only place a real call can come from.
          ...(testing === undefined ? {} : { testing: { baseUrl: testing.providerBaseUrl } }),
        });
        // Gone once: the model engine is off until the API restarts. It is never started again.
        broker.onExit(() => {
          reason = "broker_exited";
          input.logger?.warn("campaign model engine off: the broker exited");
        });
      } catch {
        reason = "broker_not_started";
      }
    }
  }
  key = undefined;
  if (reason !== null) input.logger?.warn(`campaign model engine off: ${reason}`);
  let disabled = input.disabled === true;
  /** The first reason of all: what is missing; then an anomaly; then the operator's switch. */
  const why = (): ModelEngineOffReason | null => reason ?? (disabled ? "model_disabled" : null);

  return {
    state: () => ({ selected: true, on: why() === null && broker?.state() === "running", reason: why(), model }),
    broker: () => (why() === null && broker?.state() === "running" ? broker : null),
    testing,
    spend: () => ({ campaignCapMicro, monthCapMicro, lifetimeCapMicro, price }),
    spendConfig(at) {
      if (model === null || table === null) return null;
      // The price is read again: an entry that was fresh at the start may be stale now.
      const current = priceOf(table, model, at ?? (input.now ?? (() => new Date()))());
      if (!current.ok || campaignCapMicro === 0 || monthCapMicro === 0 || lifetimeCapMicro === 0) return null;
      if (campaignCapMicro > monthCapMicro || monthCapMicro > lifetimeCapMicro) return null;
      return { model, price: current.price, served: [model, ...(current.price.served ?? [])] };
    },
    trip(kind, why = "spend_anomaly") {
      if (reason === null) reason = why;
      // The broker itself refuses from here on, and cuts what it has in flight.
      broker?.trip();
      input.logger?.warn(`campaign model engine off: ${why} (${kind})`);
    },
    setDisabled(value) {
      disabled = value;
    },
    async stop() {
      await broker?.stop();
    },
  };
}
