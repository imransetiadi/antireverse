import type { AuthorizeResult, CampaignEndReason, CampaignIntensity } from "@antireverse/protocol";
import { isPathExcluded } from "@antireverse/protocol";
import type { Broker, BrokerAnswer, BrokerCall } from "@antireverse/prove";
import { createGate, type GateControl, type GateRecord, type GateSend } from "../src/campaign/gate.ts";
import { createModelState, MODEL_GATE_PROFILE, type ModelState, modelJudge } from "../src/campaign/model-host.ts";
import type { PinnedResponse } from "../src/prove/verify.ts";

// Slice 15b, step A: a model Campaign's gate with every dependency a stand-in (as campaign-gate.test.ts does for the
// stand-in's), and a scripted broker — the "model" is the test. Nothing here opens a socket to a target or a provider.

export const HOST = "shop.acme-shop.io";
export const ROE = "roe_0123456789abcdef01234567";
export const CAMPAIGN = "cmp_0123456789abcdef01234567";
export const EXCLUSIONS = ["/trap", "/admin"];

export const ok = (status = 200, body = "ok", headers: Record<string, string | string[]> = {}): PinnedResponse => ({
  ok: true,
  status,
  headers: { "content-type": "text/html", ...headers },
  headerBytes: 0,
  body: Buffer.from(body),
  truncated: false,
  remoteAddress: "203.0.113.10",
  bytesRead: Buffer.byteLength(body),
});

export function modelHarness(
  options: {
    intensity?: CampaignIntensity;
    queries?: "none" | "allowed";
    respond?: (send: GateSend, n: number) => PinnedResponse | Promise<PinnedResponse>;
  } = {},
) {
  const intensity = options.intensity ?? "safe-active";
  const state: ModelState = createModelState(intensity, options.queries ?? "allowed");
  const control: GateControl = { killed: false, suspended: false, stopRequested: false, deletionPending: false };
  const world = { clock: Date.parse("2026-12-01T10:00:00.000Z"), control };
  /** The target's own request log: what the transport was asked to send. */
  const sent: GateSend[] = [];
  const records: GateRecord[] = [];
  const ends: CampaignEndReason[] = [];
  const controller = new AbortController();
  const gate = createGate({
    campaign: { id: CAMPAIGN, host: HOST, roeId: ROE, intensity },
    judge: modelJudge(state),
    profile: MODEL_GATE_PROFILE,
    control: async () => ({ ...world.control }),
    // The Rules exclude two prefixes; everything else on the host is in scope.
    authorize: async (request): Promise<AuthorizeResult> =>
      isPathExcluded(request.path, EXCLUSIONS)
        ? { allowed: false, reason: "path_excluded" }
        : { allowed: true, roe_id: ROE },
    async transport(send) {
      sent.push(send);
      world.clock += 20;
      return (options.respond ?? (() => ok()))(send, sent.length);
    },
    async record(entry) {
      records.push({ ...entry });
    },
    async settle(entry) {
      const index = records.findIndex((row) => row.seq === entry.seq);
      if (records[index]?.outcome !== "sending") throw new Error("settled a row that is not sending");
      records[index] = { ...entry };
    },
    now: () => world.clock,
    async sleep(ms) {
      world.clock += ms;
    },
    signal: controller.signal,
    onEnd(reason) {
      ends.push(reason);
      controller.abort(reason);
    },
  });
  return { gate, state, world, sent, records, ends, controller, intensity };
}

export type Turn = BrokerAnswer | { content: unknown[]; stop?: string | null; model?: string } | "hang";

/** A broker whose answers are the test's script, turn by turn. Records what it was asked. */
export function scriptedBroker(
  script: (call: BrokerCall, index: number) => Turn | Promise<Turn>,
  model = "claude-opus-5-5",
) {
  const calls: BrokerCall[] = [];
  const signals: (AbortSignal | undefined)[] = [];
  const exits: (() => void)[] = [];
  let running = true;
  const broker: Pick<Broker, "call" | "onExit" | "state"> = {
    state: () => (running ? "running" : "exited"),
    onExit(listener) {
      exits.push(listener);
    },
    async call(request, signal) {
      if (!running) return { ok: false, error: "unavailable" };
      const index = calls.push(structuredClone(request)) - 1;
      signals.push(signal);
      const turn = await script(request, index);
      if (turn === "hang") {
        return new Promise<BrokerAnswer>((resolve) => {
          signal?.addEventListener("abort", () => resolve({ ok: false, error: "aborted" }), { once: true });
          exits.push(() => resolve({ ok: false, error: "unavailable" }));
        });
      }
      if ("ok" in turn) return turn;
      return {
        ok: true,
        stop: turn.stop === undefined ? "tool_use" : turn.stop,
        model: turn.model ?? model,
        usage: { input_tokens: 10, output_tokens: 5, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 },
        content: JSON.stringify(turn.content),
        // As the real broker: the tool call is read from the answer itself.
        ...toolsOf(turn.content),
      };
    },
  };
  return {
    broker,
    calls,
    signals,
    /** The broker exits. */
    exit() {
      running = false;
      for (const listener of exits.splice(0)) listener();
    },
  };
}

function toolsOf(content: unknown[]): { tools: number; tool: { id: string; name: string; input: unknown } | null } {
  const calls = content.filter(
    (block): block is { type: string; id: string; name: string; input: unknown } =>
      typeof block === "object" && block !== null && (block as { type?: unknown }).type === "tool_use",
  );
  const first = calls[0];
  return {
    tools: calls.length,
    tool: first === undefined ? null : { id: first.id, name: first.name, input: first.input },
  };
}

let ids = 0;
export const use = (name: string, input: unknown) => ({ type: "tool_use", id: `toolu_${++ids}`, name, input });
export const request = (input: Record<string, unknown>) => ({ content: [use("request", input)] });
export const DONE = { content: [use("done", {})] };
