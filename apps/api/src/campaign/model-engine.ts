// The model engine of the API, as a whole (slice 15b, step A; ticket §7 and §8): whether it is selected, whether it
// is on, and — when it is — the broker that holds the provider key.
//
// Nothing calls a model by default. The model engine is on only when all of this holds: Campaigns are on, the engine
// is selected (`AR_PROVE_ENGINE=model`), a model is named, the key variable was set, the spend controls allow it, the
// network-denial self-test passed at start, and the broker is running. If any is missing the API starts all the same,
// `GET /v1/ops/prove` says which, and a model Campaign is refused at creation — there is no fallback to the stand-in
// for a service that selected the model.
//
// Step A: the spend controls (the price table, the ledger, the two caps) are step C of the slice. Until they exist
// NO environment turns the model engine on — the reason is `spend_controls_not_built` — and only a test, through an
// option no variable or request sets, runs it, against a fake provider on a loopback address.
//
// The key: read once, here, only to place it in the broker's environment; the variable is deleted from this
// process's environment whether or not a broker is started, and no reference is kept.
import { MODEL_ENGINE_VARIABLES, type ModelEngineOffReason } from "@antireverse/protocol";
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
  /** Stops the broker (the API shuts down). */
  stop(): Promise<void>;
}

/** A model engine that was not selected: the stand-in runs. */
export const NO_MODEL_ENGINE: ModelEngine = Object.freeze({
  state: () => ({ selected: false, on: false, reason: "not_selected" as const, model: null }),
  broker: () => null,
  testing: undefined,
  stop: async () => {},
});

/** The broker's own ceiling in step A: calls it sends before it refuses (priced from the price table in step C). */
const BROKER_CALLS_MAX = 2_000;

/**
 * Reads the engine's variables, deletes the key from `env`, and — where everything holds — proves the network denial
 * and starts the broker. Throws a TypeError for a value of `AR_PROVE_ENGINE` that is not one (the start fails, naming
 * the variable).
 */
export async function startModelEngine(input: {
  env: Record<string, string | undefined>;
  campaignsEnabled: boolean;
  testing?: ModelEngineTesting | undefined;
  logger?: Logger | undefined;
  /** What the start-up self-test of the sandbox came to, when the caller ran it. */
  sandbox?: NetworkDenial | undefined;
}): Promise<ModelEngine> {
  const { env, testing } = input;
  // First, whatever follows: this process keeps no key.
  let key = scrubKey(env);
  const chosen = env[MODEL_ENGINE_VARIABLES.engine];
  if (chosen !== undefined && chosen !== "" && chosen !== "stand-in" && chosen !== "model") {
    throw new TypeError(`${MODEL_ENGINE_VARIABLES.engine} must be stand-in or model.`);
  }
  const selected = testing !== undefined || chosen === "model";
  if (!selected) return NO_MODEL_ENGINE;

  const model = testing?.model ?? env[MODEL_ENGINE_VARIABLES.model] ?? null;
  let broker: Broker | null = null;
  let reason: ModelEngineOffReason | null = null;
  if (!input.campaignsEnabled) reason = "campaigns_disabled";
  // Step A: no environment turns the model engine on.
  else if (testing === undefined) reason = "spend_controls_not_built";
  else if (model === null || model === "") reason = "model_missing";
  else if (key === undefined) reason = "key_missing";
  else {
    // The sandbox's self-test, run once at the start by the caller (or here, for a caller that did not).
    const denial =
      input.sandbox ?? (await selfTestNetworkDenied(testing.wrapper === undefined ? {} : { wrapper: testing.wrapper }));
    if (!denial.denied) reason = "network_denial_unproven";
    else {
      try {
        broker = startBroker({
          key,
          config: { model, effort: "medium", system: MODEL_SYSTEM_PROMPT, callsMax: BROKER_CALLS_MAX },
          testing: { baseUrl: testing.providerBaseUrl },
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

  return {
    state: () => ({ selected: true, on: reason === null && broker?.state() === "running", reason, model }),
    broker: () => (reason === null && broker?.state() === "running" ? broker : null),
    testing,
    async stop() {
      await broker?.stop();
    },
  };
}
