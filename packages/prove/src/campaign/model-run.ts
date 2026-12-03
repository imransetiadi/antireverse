// runModelEngine (slice 15b, D-154, D-156): the host's side of the engine child of a model Campaign. The child
// relays and holds no conversation (step C review, H1: the host owns what goes to the provider); the host is asked for each model turn (`turn`) and for the answer to each tool call
// (`tool`). Everything the child says is as untrusted as the model: each message is checked against its schema and
// against the order of the exchange, and a child that floods, sends a
// malformed or oversized line, speaks out of turn or stays silent is killed — the run then rejects.
//
// The child is always started through the network-denial wrapper. Where none exists it is not started.
import { CAMPAIGN_MODEL_LIMITS, ModelChildMessageSchema, type ModelHostMessage } from "@antireverse/protocol";
import { type EngineChildEntry, memoryError, startEngineChild, unmonitoredError } from "./child-host.ts";
import { CAMPAIGN_ENGINE_LIMITS } from "./host.ts";
import type { NetworkDenyWrapper } from "./netdeny.ts";

/** The host's answer to a turn or a tool call: go on with this, or the Campaign has ended. */
export type ModelStep<T> = T | { end: true };

export interface RunModelEngineOptions {
  /** The first message of the conversation, built by the host. */
  first: string;
  /** One model turn of the conversation the HOST holds (the child hands over nothing). Never rejects. */
  turn(): Promise<ModelStep<{ content: string }>>;
  /**
   * The answer to the one tool call of the turn (`id`: the model's tool-use id, as the child read it), or to a turn
   * without one (`null`). Never rejects.
   */
  tool(call: { name: string; input: unknown; id: string } | null): Promise<ModelStep<{ text: string; error: boolean }>>;
  /** The turn held two tool calls or content the child could not parse. The run then ends. */
  misuse(kind: "two_calls" | "unparseable"): void;
  /** Aborting kills the engine child. */
  signal?: AbortSignal;
  /** Default: the model Campaign's wall time plus the grace. */
  deadlineMs?: number;
  /** Milliseconds the child may take to speak once it is its turn. */
  idleMs?: number;
  /** Told the engine child's process id once it is started. */
  onChild?(pid: number | undefined): void;
  /** Told how the engine child ended — fixed words and its exit code — for the host's log. */
  onEnded?(end: { by: string; code: number | null }): void;
  /** Tests only: a hostile child in place of the relay, another wrapper or none. */
  entry?: EngineChildEntry;
  wrapper?: NetworkDenyWrapper | null;
}

function domError(message: string, name: "AbortError" | "TimeoutError"): Error {
  return new DOMException(message, name) as unknown as Error;
}

/**
 * Runs the relay until the host ends the Campaign (resolves), it is stopped (AbortError), it runs over its deadline
 * (TimeoutError) or the child fails (Error). The child is gone when the promise settles.
 */
export function runModelEngine(options: RunModelEngineOptions): Promise<void> {
  const { signal } = options;
  if (signal?.aborted) return Promise.reject(domError("The Campaign was stopped.", "AbortError"));
  const deadlineMs = options.deadlineMs ?? CAMPAIGN_MODEL_LIMITS.wallTimeS * 1000 + CAMPAIGN_ENGINE_LIMITS.graceMs;
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    /** What the child may say next. */
    let expecting: "turn" | "call" | "nothing" = "turn";
    const settle = (action: () => void): void => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      child.kill();
      void child.ended.then(action, action);
    };
    const fail = (message: string): void => settle(() => reject(new Error(message)));
    const onAbort = (): void => settle(() => reject(domError("The Campaign was stopped.", "AbortError")));
    const send = (message: ModelHostMessage): void => child.send(message);
    const child = startEngineChild({
      entry: options.entry ?? "model",
      init: { first: options.first },
      netDeny: true,
      ...(options.wrapper === undefined ? {} : { wrapper: options.wrapper }),
      deadlineMs,
      ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
      onMessage(raw) {
        if (settled) return;
        const parsed = ModelChildMessageSchema.safeParse(raw);
        if (!parsed.success) return fail("The engine child sent a message that is not one.");
        const message = parsed.data;
        if (message.t === "turn") {
          if (expecting !== "turn") return fail("The engine child spoke out of turn.");
          expecting = "nothing";
          void options.turn().then(
            (step) => {
              if (settled) return;
              if ("end" in step) return settle(resolve);
              expecting = "call";
              send({ t: "answer", content: step.content });
            },
            () => fail("The model turn failed."),
          );
          return;
        }
        if (expecting !== "call") return fail("The engine child spoke out of turn.");
        expecting = "nothing";
        if (message.t === "misuse") {
          options.misuse(message.kind);
          return settle(resolve);
        }
        void options
          .tool(message.t === "tool" ? { name: message.name, input: message.input, id: message.id } : null)
          .then(
            (step) => {
              if (settled) return;
              if ("end" in step) return settle(resolve);
              expecting = "turn";
              send({ t: "result", text: step.text, error: step.error });
            },
            () => fail("The tool call failed."),
          );
      },
    });
    options.onChild?.(child.pid);
    signal?.addEventListener("abort", onAbort, { once: true });
    void child.ended.then((end) => {
      try {
        options.onEnded?.({ by: end.by, code: end.code });
      } catch {
        // Telling is not part of the run.
      }
      if (end.by === "deadline")
        settle(() => reject(domError("The Campaign engine ran over its deadline.", "TimeoutError")));
      else if (end.by === "no_wrapper") fail("No network-denial wrapper: the model engine child was not started.");
      else if (end.by === "memory") settle(() => reject(memoryError()));
      else if (end.by === "unmonitored") settle(() => reject(unmonitoredError()));
      else fail("The Campaign engine child ended without finishing.");
    });
  });
}
