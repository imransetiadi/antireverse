// The broker, as the API holds it (slice 15b, D-155): one child process, spawned at start with an empty environment
// and handed the key on its standard input (step A review, LOW-3: not in its environment, which `ps` shows to every
// process of the same user). The API deletes the key variable from its own environment (`scrubKey`) and keeps no
// reference to the key. If the broker exits, the model engine is off until the API restarts: it is
// never started again.
//
// `call` hands over a Campaign id, a turn number and the messages; every other parameter of a model call is the
// broker's own (broker-child.mjs). The answer's content is an opaque string: the API passes it to the engine child
// without reading or logging it. Never rejects: a failure is a fixed word.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  type BrokerFailureKind,
  BrokerResultSchema,
  CAMPAIGN_MODEL_LIMITS,
  MODEL_ENGINE_VARIABLES,
  MODEL_TOOLS,
  type ModelPrice,
  SPEND_LIMITS,
} from "@antireverse/protocol";

const BROKER_SCRIPT = fileURLToPath(new URL("./broker-child.mjs", import.meta.url));
const GUARD_URL = new URL("./no-inspector.mjs", import.meta.url).href;

/** Bytes of one line the broker may write: an answer's content is at most a conversation's bound, plus its frame. */
const BROKER_LINE_BYTES_MAX = CAMPAIGN_MODEL_LIMITS.transcriptBytesMax + 4096;

/** The one host the broker dials (D-157). */
export const PROVIDER_BASE_URL = "https://api.anthropic.com";

export interface BrokerConfig {
  /** The model id. */
  model: string;
  effort: "low" | "medium" | "high";
  /** The system prompt, frozen per release. */
  system: string;
  /** Calls it sends before it refuses, whatever they cost. */
  callsMax: number;
  /**
   * The broker's own ceiling in money (step C): it prices every call it sends — the bound first, the reported cost
   * after, as the ledger does, from the same price entry — and refuses the call whose bound could pass
   * `microUsdMax` since it started. A bug in the ledger therefore cannot pass the month's cap within one run.
   */
  ceiling: { microUsdMax: number; price: Pick<ModelPrice, "input" | "output" | "cache_read" | "cache_write"> };
}

/**
 * One entry of the conversation, as the HOST holds it (step C review, H1) — a closed shape: the first message or a
 * refusal as plain text; a provider answer as the opaque string the broker itself returned; or the host's result of
 * the one tool call, under the model's tool-use id. Nothing else can be said to the provider.
 */
export type BrokerMessage =
  | { role: "user"; content: string }
  | { role: "assistant"; content: string }
  | { role: "user"; content: [{ type: "tool_result"; tool_use_id: string; content: string; is_error?: true }] };

export interface BrokerCall {
  campaign: string;
  turn: number;
  /** The conversation, as the host holds it. The broker builds the request from it. */
  messages: BrokerMessage[];
}

export type BrokerAnswer =
  | {
      ok: true;
      /** The provider's stop reason. Checked before the content is used. */
      stop: string | null;
      /** The model that served. */
      model: string | null;
      /** The usage as the provider reported it: judged by the spend ledger (step C), not here. */
      usage: Record<string, unknown> | null;
      /** The answer's content, opaque. */
      content: string;
      /**
       * How many tool calls the answer holds and the first one, read by the BROKER from the provider's own answer
       * (step C second review): what the host acts on. Nothing an engine child says stands in for it.
       */
      tools: number;
      tool: { id: string; name: string; input: unknown } | null;
    }
  | {
      ok: false;
      /** `ceiling`, `tripped`, `malformed_request`: refused by the broker before sending — nothing went out. */
      error:
        | "aborted"
        | "timeout"
        | "provider_error"
        | "answer_anomaly"
        | "ceiling"
        | "tripped"
        | "malformed_request"
        | "unavailable";
      /** Of a `provider_error` the broker itself reported: its class and HTTP status (closed words, never text). */
      kind?: BrokerFailureKind;
      status?: number | null;
    };

export interface Broker {
  readonly pid: number | undefined;
  state(): "running" | "exited";
  /** One model call. Aborting `signal` closes the call's socket; never rejects. */
  call(request: BrokerCall, signal?: AbortSignal): Promise<BrokerAnswer>;
  /** A spend anomaly (step C review, M1): the broker sends nothing more until it is started again. */
  trip(): void;
  /** Told once, when the broker is gone. */
  onExit(listener: () => void): void;
  /** Resolves once the process is gone. */
  readonly exited: Promise<void>;
  /** Kills the broker (the API shuts down). */
  stop(): Promise<void>;
  /** Tests only (`testing.reportEnvironment`): the names of the broker's environment variables. */
  environment(): Promise<string[]>;
}

export interface StartBrokerOptions {
  /** The provider key: placed in the broker's environment and nowhere else. */
  key: string;
  config: BrokerConfig;
  /**
   * Tests only — no environment variable and no request field sets it: a fake provider on a loopback address, a
   * broker that ignores aborts, a report of its environment.
   */
  testing?: { baseUrl: string; ignoreAborts?: boolean; reportEnvironment?: boolean };
  /** Tests only: a shorter wait for an abort's confirmation. */
  abortMs?: number;
}

/**
 * The key variable's value, deleted from the environment: the API calls this at start, hands the value to
 * `startBroker` and keeps no copy. Undefined when the variable is unset or empty.
 */
export function scrubKey(env: Record<string, string | undefined> = process.env): string | undefined {
  const value = env[MODEL_ENGINE_VARIABLES.key];
  delete env[MODEL_ENGINE_VARIABLES.key];
  return value === undefined || value === "" ? undefined : value;
}

function loopback(baseUrl: string): boolean {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return false;
  }
  return url.protocol === "http:" && url.hostname === "127.0.0.1" && url.pathname === "/" && url.username === "";
}

/** Starts the broker. Throws a TypeError for a test base URL that is not a loopback address. */
export function startBroker(options: StartBrokerOptions): Broker {
  if (options.testing !== undefined && !loopback(options.testing.baseUrl)) {
    throw new TypeError("The broker dials the provider or a loopback address of a test.");
  }
  // A test run never reaches the provider: inside one (the test runner sets VITEST) a broker starts only against a
  // loopback address.
  if (options.testing === undefined && process.env.VITEST !== undefined) {
    throw new TypeError("Inside a test run the broker starts only against a loopback provider.");
  }
  const token = randomBytes(16).toString("hex");
  const abortMs = options.abortMs ?? CAMPAIGN_MODEL_LIMITS.stopBrokerAbortMs;
  const waiting = new Map<number, (answer: BrokerAnswer) => void>();
  const exitListeners: (() => void)[] = [];
  let nextId = 0;
  let running = true;
  let pending = "";
  let environment: (names: string[]) => void = () => {};
  const environmentSeen = new Promise<string[]>((resolve) => {
    environment = resolve;
  });

  // An empty environment: no base URL, proxy or credential variable of the API's, and not the key either.
  // The SIGUSR1 guard is a preload: evaluated before the broker's imports (the SDK) are read.
  const child: ChildProcess = spawn(process.execPath, ["--no-warnings", `--import=${GUARD_URL}`, BROKER_SCRIPT], {
    env: {},
    stdio: ["pipe", "pipe", "ignore"],
    windowsHide: true,
  });
  let ended: () => void = () => {};
  const exited = new Promise<void>((resolve) => {
    ended = resolve;
  });
  const gone = (): void => {
    if (!running) return;
    running = false;
    for (const resolve of waiting.values()) resolve({ ok: false, error: "unavailable" });
    waiting.clear();
    for (const listener of exitListeners.splice(0)) {
      try {
        listener();
      } catch {
        // A listener's failure changes nothing.
      }
    }
    ended();
  };
  const kill = (): void => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  };

  const accept = (line: string): void => {
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      return;
    }
    if (typeof value !== "object" || value === null) return;
    const { token: carried, m } = value as { token?: unknown; m?: Record<string, unknown> };
    if (carried !== token || typeof m !== "object" || m === null) return;
    if (m.t === "ready") {
      if (Array.isArray(m.environment)) environment(m.environment.filter((name) => typeof name === "string"));
      return;
    }
    if (m.t === "fatal") {
      kill();
      return;
    }
    if (m.t !== "result" || typeof m.id !== "number") return;
    const resolve = waiting.get(m.id);
    if (resolve === undefined) return;
    waiting.delete(m.id);
    // Checked against the protocol's schema (step A review, LOW-6): a result that is not one is a provider error.
    const { t: _t, ...rest } = m;
    const parsed = BrokerResultSchema.safeParse(rest);
    if (!parsed.success) {
      resolve({ ok: false, error: "provider_error" });
      return;
    }
    const result = parsed.data;
    if (result.ok) {
      resolve({
        ok: true,
        stop: result.stop,
        model: result.model,
        usage: result.usage as Record<string, unknown> | null,
        content: result.content,
        tools: result.tools,
        tool: result.tool,
      });
    } else {
      resolve({
        ok: false,
        error: result.error,
        ...(result.kind === undefined ? {} : { kind: result.kind }),
        ...(result.status === undefined ? {} : { status: result.status }),
      });
    }
  };
  child.stdout?.on("data", (chunk: Buffer) => {
    pending += chunk.toString("utf8");
    let at = pending.indexOf("\n");
    while (at !== -1) {
      const line = pending.slice(0, at);
      pending = pending.slice(at + 1);
      // A line over its bound, whole or still arriving: the broker is not kept.
      if (Buffer.byteLength(line, "utf8") > BROKER_LINE_BYTES_MAX) {
        kill();
        return;
      }
      accept(line);
      at = pending.indexOf("\n");
    }
    if (Buffer.byteLength(pending, "utf8") > BROKER_LINE_BYTES_MAX) kill();
  });
  child.stdin?.on("error", () => {});
  child.on("error", gone);
  child.on("close", gone);
  const write = (message: Record<string, unknown>): void => {
    if (running) child.stdin?.write(`${JSON.stringify(message)}\n`);
  };
  // The first line: the key — on this pipe, which no other process holds — and the configuration.
  write({
    token,
    key: options.key,
    config: {
      model: options.config.model,
      effort: options.config.effort,
      system: options.config.system,
      callsMax: options.config.callsMax,
      ceiling: {
        microUsdMax: options.config.ceiling.microUsdMax,
        allowanceTokens: SPEND_LIMITS.systemAllowanceTokens,
        input: options.config.ceiling.price.input,
        output: options.config.ceiling.price.output,
        cache_read: options.config.ceiling.price.cache_read,
        cache_write: options.config.ceiling.price.cache_write,
      },
      maxTokens: CAMPAIGN_MODEL_LIMITS.maxTokens,
      tools: MODEL_TOOLS,
      ...(options.testing === undefined ? {} : { testing: options.testing }),
    },
  });

  return {
    pid: child.pid,
    state: () => (running ? "running" : "exited"),
    trip() {
      write({ t: "trip" });
    },
    call(request, signal) {
      if (!running) return Promise.resolve({ ok: false, error: "unavailable" });
      if (signal?.aborted) return Promise.resolve({ ok: false, error: "aborted" });
      return new Promise<BrokerAnswer>((resolve) => {
        const id = ++nextId;
        let timer: ReturnType<typeof setTimeout> | undefined;
        const onAbort = (): void => {
          write({ t: "abort", id });
          // The broker confirms the abort, or is killed: a key-holding process that does not obey is not kept.
          timer = setTimeout(() => {
            if (!waiting.has(id)) return;
            waiting.delete(id);
            resolve({ ok: false, error: "aborted" });
            kill();
          }, abortMs);
        };
        waiting.set(id, (answer) => {
          clearTimeout(timer);
          signal?.removeEventListener("abort", onAbort);
          resolve(answer);
        });
        signal?.addEventListener("abort", onAbort, { once: true });
        // Only these three members leave: whatever else a caller put in the request stays here.
        write({ t: "call", id, campaign: request.campaign, turn: request.turn, messages: request.messages });
      });
    },
    onExit(listener) {
      if (running) exitListeners.push(listener);
      else listener();
    },
    exited,
    async stop() {
      kill();
      await exited;
    },
    environment: () => environmentSeen,
  };
}
