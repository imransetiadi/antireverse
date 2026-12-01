// runModelEngine (slice 15b, D-154, D-156): the host's side of the engine child of a model Campaign. The child holds
// the conversation and relays; the host is asked for each model turn (`turn`) and for the answer to each tool call
// (`tool`). Everything the child says is as untrusted as the model: each message is checked against its schema and
// against the order of the exchange, the conversation it hands over is bounded, and a child that floods, sends a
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
  /** One model turn for this conversation (`bytes`: its size as handed over). Never rejects. */
  turn(messages: unknown[], bytes: number): Promise<ModelStep<{ content: string }>>;
  /** The answer to the one tool call of the turn, or to a turn without one (`null`). Never rejects. */
  tool(call: { name: string; input: unknown } | null): Promise<ModelStep<{ text: string; error: boolean }>>;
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
    /** Bytes of text the host gave the child: its first message, every answer and every tool result. */
    let given = Buffer.byteLength(options.first, "utf8");
    /** Bytes of conversations handed over so far. */
    let forwarded = 0;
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
          const bytes = Buffer.byteLength(JSON.stringify(message.messages), "utf8");
          if (bytes > CAMPAIGN_MODEL_LIMITS.transcriptBytesMax) return fail("The conversation is over its bound.");
          // The conversation is made of what the host gave the child and nothing else (step A review, LOW-7): twice
          // that (JSON escapes a character as two at most, the gate's text holding no control character) and a frame
          // per message. A child that adds text of its own is not given a model call for it.
          if (bytes > 2 * given + 600 * message.messages.length + 2048) {
            return fail("The conversation holds text the host never gave the engine child.");
          }
          forwarded += bytes;
          if (forwarded > CAMPAIGN_MODEL_LIMITS.forwardedBytesMax)
            return fail("The conversations are over their bound in all.");
          expecting = "nothing";
          void options.turn(message.messages, bytes).then(
            (step) => {
              if (settled) return;
              if ("end" in step) return settle(resolve);
              expecting = "call";
              given += Buffer.byteLength(step.content, "utf8");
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
        void options.tool(message.t === "tool" ? { name: message.name, input: message.input } : null).then(
          (step) => {
            if (settled) return;
            if ("end" in step) return settle(resolve);
            expecting = "turn";
            given += Buffer.byteLength(step.text, "utf8");
            send({ t: "result", text: step.text, error: step.error });
          },
          () => fail("The tool call failed."),
        );
      },
    });
    options.onChild?.(child.pid);
    signal?.addEventListener("abort", onAbort, { once: true });
    void child.ended.then((end) => {
      if (end.by === "deadline")
        settle(() => reject(domError("The Campaign engine ran over its deadline.", "TimeoutError")));
      else if (end.by === "no_wrapper") fail("No network-denial wrapper: the model engine child was not started.");
      else if (end.by === "memory") settle(() => reject(memoryError()));
      else if (end.by === "unmonitored") settle(() => reject(unmonitoredError()));
      else fail("The Campaign engine child ended without finishing.");
    });
  });
}
