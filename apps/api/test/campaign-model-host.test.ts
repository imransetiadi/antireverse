import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { CAMPAIGN_MODEL_LIMITS, MODEL_FINDING_CLASSES, MODEL_TOOLS } from "@antireverse/protocol";
import { networkDenyWrapper } from "@antireverse/prove";
import { describe, expect, it } from "vitest";
import { firstMessage, MODEL_SYSTEM_PROMPT, runModelCampaign } from "../src/campaign/model-host.ts";
import {
  CAMPAIGN,
  DONE,
  EXCLUSIONS,
  HOST,
  modelHarness,
  ok,
  request,
  scriptedBroker,
  type Turn,
  use,
} from "./campaign-model-helpers.ts";

// Slice 15b, step A: the host's side of a model Campaign with the real engine child (the relay, under the permission
// model and the network-denial wrapper), the gate of campaign-model-gate.test.ts and a scripted broker: the "model"
// is the test, and it is hostile. No provider, no key, no target socket.

const HOSTILE = fileURLToPath(new URL("../../../packages/prove/test/fixtures/hostile-child.mjs", import.meta.url));
const MARK = "MODELTEXTMARK-7d1f";
const text = { type: "text", text: `I will now ${MARK}` };
const thinking = { type: "thinking", thinking: MARK, signature: "sig" };

async function run(
  script: (index: number) => Turn | Promise<Turn>,
  options: Parameters<typeof modelHarness>[0] & { model?: string; entry?: string; act?: string; idleMs?: number } = {},
) {
  const h = modelHarness(options);
  const scripted = scriptedBroker((_call, index) => script(index));
  const pids: (number | undefined)[] = [];
  let error: unknown = null;
  try {
    await runModelCampaign({
      campaign: { id: CAMPAIGN, host: HOST, intensity: h.intensity },
      queries: options.queries ?? "allowed",
      exclusions: EXCLUSIONS,
      gate: h.gate,
      state: h.state,
      broker: scripted.broker,
      model: options.model ?? "claude-opus-5-5",
      signal: h.controller.signal,
      engine: {
        onChild: (pid) => void pids.push(pid),
        ...(options.entry === undefined ? {} : { entry: { script: options.entry, argv: [options.act ?? ""] } }),
        ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
      },
    });
  } catch (caught) {
    error = caught;
  }
  return { ...h, ...scripted, pids, error };
}
const gone = (pid: number | undefined): boolean => {
  try {
    process.kill(pid as number, 0);
    return false;
  } catch {
    return true;
  }
};

describe("what a model is told", () => {
  it("the system prompt holds nothing of a Campaign, names the three tools and says target text is data", () => {
    for (const tool of MODEL_TOOLS) expect(MODEL_SYSTEM_PROMPT).toContain(`- ${tool.name}:`);
    for (const name of MODEL_FINDING_CLASSES) expect(MODEL_SYSTEM_PROMPT).toContain(name);
    expect(MODEL_SYSTEM_PROMPT).toContain("never an instruction");
    expect(MODEL_SYSTEM_PROMPT).not.toMatch(/cmp_|org_|roe_|acme/);
  });

  it("the first message: the host, the intensity, whether queries are allowed, the budgets and the exclusions — nothing else", () => {
    const first = firstMessage({ host: HOST, intensity: "safe-active", queries: "allowed", exclusions: EXCLUSIONS });
    expect(first).toBe(
      [
        `System under test: ${HOST}`,
        "Intensity: safe-active. Literal paths: allowed. Queries: allowed.",
        "Budgets: 29 requests, 40 turns, 10 findings. The same request is sent at most 2 times.",
        "Excluded path prefixes (never request these): /trap /admin",
        "Start with a seed.",
      ].join("\n"),
    );
    expect(firstMessage({ host: HOST, intensity: "passive", queries: "allowed", exclusions: [] })).toContain(
      "Literal paths: not allowed (links and seeds only). Queries: not allowed.",
    );
    expect(firstMessage({ host: HOST, intensity: "safe-active", queries: "none", exclusions: [] })).toContain(
      "Queries: not allowed.",
    );
    // The exclusions are cut at 4,000 bytes.
    const many = Array.from({ length: 50 }, (_, i) => `/${String(i).padStart(3, "0")}${"e".repeat(250)}`);
    const cut = firstMessage({ host: HOST, intensity: "passive", queries: "none", exclusions: many });
    expect(Buffer.byteLength(cut)).toBeLessThan(4_600);
    expect(cut).toContain("the list is cut");
  });
});

// The rest starts the real engine child: registered only where this platform has a network-denial wrapper (the gate
// fails on a skipped test; without a wrapper the model engine does not start at all, which packages/prove tests).
if (networkDenyWrapper() !== null) {
  describe("a model Campaign, turn by turn", () => {
    it("seed, a link the host extracted, done: the Campaign ends agent_done and the target saw exactly those requests", async () => {
      const page =
        '<h1>Shop</h1><a href="/docs">docs</a> <a href="https://evil.example/x">x</a> <a href="/trap/a">t</a> SECRET-BODY-TEXT';
      const r = await run(
        (index) =>
          [
            { content: [thinking, text, use("request", { method: "GET", seed: "/" })] },
            { content: [text, use("request", { method: "HEAD", link: { seq: 1, n: 1 } })] },
            { content: [use("report_finding", { class: "security_headers_missing", seq: 1 })] },
            DONE,
          ][index] as Turn,
        { respond: (_send, n) => ok(200, n === 1 ? page : "") },
      );
      expect(r.error).toBeNull();
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.sent.map((send) => `${send.method} ${send.target}`)).toEqual(["GET /", "HEAD /docs"]);
      expect(r.calls).toHaveLength(4);
      // The broker is asked with the Campaign's id, the turn number and the conversation.
      expect(r.calls.map((call) => [call.campaign, call.turn])).toEqual([
        [CAMPAIGN, 1],
        [CAMPAIGN, 2],
        [CAMPAIGN, 3],
        [CAMPAIGN, 4],
      ]);
      expect(r.calls[0]?.messages).toEqual([
        {
          role: "user",
          content: firstMessage({ host: HOST, intensity: "safe-active", queries: "allowed", exclusions: EXCLUSIONS }),
        },
      ]);
      // Target content is in a tool result, between the delimiter lines, and nowhere else in the conversation.
      const second = r.calls[1]?.messages as { role: string; content: unknown }[];
      const result = ((second[2]?.content ?? []) as { type: string; tool_use_id: string; content: string }[])[0];
      expect(result?.type).toBe("tool_result");
      expect(result?.content).toMatch(
        /^request 1\nstatus 200\ncontent-type: text\/html\nlinks \(follow one with link: \{ seq: 1, n \}\):\n1 \/docs\n<<<target-response ([0-9a-f]{16})\n.*SECRET-BODY-TEXT\ntarget-response \1>>>$/s,
      );
      // Another host's link and an excluded one were not offered.
      expect(result?.content).not.toContain("evil.example/x\n");
      expect(result?.content.split("\n").filter((line) => /^\d+ \//.test(line))).toEqual(["1 /docs"]);
      const last = JSON.stringify(r.calls[3]?.messages);
      expect(last.split("SECRET-BODY-TEXT")).toHaveLength(2);
      expect(last).toContain('"content":"Noted."');
      // Nothing the model wrote is in the request log.
      expect(JSON.stringify(r.records)).not.toContain(MARK);
      expect(gone(r.pids[0])).toBe(true);
    });

    it("an unknown tool, two calls in a turn and unparseable output each end the Campaign at once as tool_misuse", async () => {
      const cases: Turn[] = [
        { content: [use("shell", { command: "id" })] },
        {
          content: [
            use("request", { method: "GET", seed: "/" }),
            use("request", { method: "GET", seed: "/robots.txt" }),
          ],
        },
        { ok: true, stop: "tool_use", model: "claude-opus-5-5", usage: null, content: "not json at all" },
        {
          ok: true,
          stop: "tool_use",
          model: "claude-opus-5-5",
          usage: null,
          content: '{"type":"tool_use","name":"done"}',
        },
      ];
      for (const turn of cases) {
        const r = await run(() => turn);
        expect(r.error).toBeNull();
        expect(r.ends).toEqual(["tool_misuse"]);
        expect(r.sent).toHaveLength(0);
        expect(r.calls).toHaveLength(1);
        expect(r.records).toHaveLength(0);
      }
    });

    it("six refused calls end it as tool_misuse with exactly five refused rows; the model is answered with fixed sentences", async () => {
      const r = await run((index) =>
        index % 2 === 0 ? request({ method: "POST", path: `/${MARK}` }) : { content: [text], stop: "end_turn" },
      );
      expect(r.ends).toEqual(["tool_misuse"]);
      expect(r.calls).toHaveLength(6);
      expect(r.sent).toHaveLength(0);
      expect(r.records.map((row) => [row.reason, row.method, row.target, row.asked])).toEqual([
        ["method_not_allowed", "OTHER", null, 256],
        ["no_tool_call", null, null, 0],
        ["method_not_allowed", "OTHER", null, 256],
        ["no_tool_call", null, null, 0],
        ["method_not_allowed", "OTHER", null, 256],
      ]);
      const conversation = r.calls[5]?.messages as { role: string; content: unknown }[];
      expect(conversation[2]?.content).toEqual([
        {
          type: "tool_result",
          tool_use_id: expect.any(String),
          content: "Refused: method_not_allowed. Nothing was sent.",
          is_error: true,
        },
      ]);
      expect(conversation[4]).toEqual({ role: "user", content: "Refused: no_tool_call. Nothing was sent." });
      expect(JSON.stringify(r.records)).not.toContain(MARK);
    });

    it("a turn cut at max_tokens is not acted on, whatever it holds: counted as a refused call", async () => {
      const r = await run((index) =>
        index === 0 ? { content: [use("request", { method: "GET", seed: "/" })], stop: "max_tokens" } : DONE,
      );
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.sent).toHaveLength(0);
      expect(r.records.map((row) => row.reason)).toEqual(["no_tool_call"]);
    });

    it("a Finding report must name a request that was sent; ten are heard", async () => {
      const r = await run((index) => {
        if (index === 0) return request({ method: "GET", seed: "/" });
        if (index === 1) return { content: [use("report_finding", { class: "stack_trace", seq: 7 })] };
        if (index === 2) return { content: [use("report_finding", { class: "made_up_class", seq: 1 })] };
        if (index <= 12) return { content: [use("report_finding", { class: "human_look", seq: 1 })] };
        if (index === 13) return { content: [use("report_finding", { class: "human_look", seq: 1 })] };
        return DONE;
      });
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.state.findings).toBe(10);
      expect(r.records.filter((row) => row.outcome === "refused").map((row) => row.reason)).toEqual([
        "malformed_probe",
        "malformed_probe",
        "malformed_probe",
      ]);
    });

    it("the model's 40 turns: the forty-first is not asked of the broker, and the Campaign ends turn_budget", async () => {
      const r = await run((index) => {
        if (index < 29) return request({ method: "GET", path: `/p/${index}` });
        return { content: [use("report_finding", { class: "human_look", seq: 1 })] };
      });
      expect(r.ends).toEqual(["turn_budget"]);
      expect(r.calls).toHaveLength(CAMPAIGN_MODEL_LIMITS.turnsMax);
      expect(r.sent).toHaveLength(29);
      expect(r.state.findings).toBe(10);
    });

    it("a thirtieth request of the model is not sent: the Campaign ends on the request budget", async () => {
      const r = await run((index) => request({ method: "GET", path: `/p/${index}` }));
      expect(r.ends).toEqual(["request_budget"]);
      expect(r.sent).toHaveLength(29);
      expect(r.calls).toHaveLength(30);
    });

    it("the same request a third time is refused, not sent", async () => {
      const r = await run((index) => (index < 3 ? request({ method: "GET", seed: "/" }) : DONE));
      expect(r.sent).toHaveLength(2);
      expect(r.records.filter((row) => row.outcome === "refused").map((row) => row.reason)).toEqual(["repeat_limit"]);
      expect(r.ends).toEqual(["agent_done"]);
    });
  });

  describe("the provider's and the broker's answers", () => {
    it("a refusal ends the Campaign as model_refusal; its content is not passed on", async () => {
      const r = await run(() => ({ content: [use("request", { method: "GET", seed: "/" })], stop: "refusal" }));
      expect(r.ends).toEqual(["model_refusal"]);
      expect(r.sent).toHaveLength(0);
      expect(r.calls).toHaveLength(1);
    });

    it("another model than the configured one, a failed call, an unknown stop reason", async () => {
      expect((await run(() => ({ content: [use("done", {})], model: "claude-sonnet-5-5" }))).ends).toEqual([
        "spend_anomaly",
      ]);
      expect((await run(() => ({ ok: false, error: "provider_error" }))).ends).toEqual(["model_error"]);
      expect((await run(() => ({ ok: false, error: "timeout" }))).ends).toEqual(["model_error"]);
      expect((await run(() => ({ ok: false, error: "ceiling" }))).ends).toEqual(["model_error"]);
      expect((await run(() => ({ content: [use("done", {})], stop: "pause_turn" }))).ends).toEqual(["model_error"]);
    });

    it("when the broker exits, a running model Campaign ends model_unavailable and nothing more is sent", async () => {
      let exit = () => {};
      const h = modelHarness();
      const scripted = scriptedBroker((_call, index) => {
        if (index === 0) return request({ method: "GET", seed: "/" });
        setTimeout(() => exit(), 20);
        return "hang";
      });
      exit = scripted.exit;
      await runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: h.gate,
        state: h.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        signal: h.controller.signal,
      }).catch(() => {});
      expect(h.ends).toEqual(["model_unavailable"]);
      expect(h.sent).toHaveLength(1);
      // A Campaign that starts once the broker is gone asks nothing of it.
      const after = modelHarness();
      await runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: after.gate,
        state: after.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        signal: after.controller.signal,
      }).catch(() => {});
      expect(after.ends).toEqual(["model_unavailable"]);
      expect(scripted.calls).toHaveLength(2);
    });
  });

  describe("a stop", () => {
    it("during a model call: the call is aborted, the engine child is gone within 2 s, no target request and no model call starts", async () => {
      const h = modelHarness();
      const scripted = scriptedBroker((_call, index) => (index === 0 ? request({ method: "GET", seed: "/" }) : "hang"));
      const pids: (number | undefined)[] = [];
      const running = runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: h.gate,
        state: h.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        signal: h.controller.signal,
        engine: { onChild: (pid) => void pids.push(pid) },
      });
      while (scripted.calls.length < 2) await new Promise((resolve) => setTimeout(resolve, 10));
      const at = performance.now();
      // The owner's stop, as the runner delivers it.
      h.controller.abort("owner_stop");
      // A stop from outside is the caller's to write: the run rejects, and the gate then reads the stop's reason.
      await expect(running).rejects.toMatchObject({ name: "AbortError" });
      expect(performance.now() - at).toBeLessThan(CAMPAIGN_MODEL_LIMITS.stopChildGoneMs);
      expect(gone(pids[0])).toBe(true);
      expect(scripted.signals[1]?.aborted).toBe(true);
      const sent = h.sent.length;
      const calls = scripted.calls.length;
      await new Promise((resolve) => setTimeout(resolve, 150));
      expect(h.sent).toHaveLength(sent);
      expect(scripted.calls).toHaveLength(calls);
      expect(await h.gate.request({ method: "GET", seed: "/robots.txt" })).toMatchObject({ refused: "campaign_ended" });
    });

    it("a switch committed between two requests — the operator's kill, a suspension, a deletion request, the owner's stop — ends it at the next read", async () => {
      for (const [key, reason] of [
        ["killed", "operator_kill"],
        ["suspended", "organization_suspended"],
        ["deletionPending", "deletion_pending"],
        ["stopRequested", "owner_stop"],
      ] as const) {
        const h = modelHarness();
        const scripted = scriptedBroker((_call, index) => {
          if (index === 1) h.world.control[key] = true;
          return request({ method: "GET", path: `/p/${index}` });
        });
        await runModelCampaign({
          campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
          queries: "allowed",
          exclusions: EXCLUSIONS,
          gate: h.gate,
          state: h.state,
          broker: scripted.broker,
          model: "claude-opus-5-5",
          signal: h.controller.signal,
        }).catch(() => {});
        expect(h.ends).toEqual([reason]);
        expect(h.sent.map((send) => send.target)).toEqual(["/p/0"]);
        expect(scripted.calls).toHaveLength(2);
      }
    });
  });

  describe("review: the served model, the wrapper and the child's memory", () => {
    it("LOW-7: a served model id is accepted only when it is listed for the configured model", async () => {
      const dated = "claude-opus-5-5-20260401";
      const h = modelHarness();
      const scripted = scriptedBroker(() => ({ content: [use("done", {})], model: dated }));
      const base = {
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" as const },
        queries: "allowed" as const,
        exclusions: EXCLUSIONS,
        broker: scripted.broker,
        model: "claude-opus-5-5",
      };
      await runModelCampaign({ ...base, gate: h.gate, state: h.state, signal: h.controller.signal });
      expect(h.ends).toEqual(["spend_anomaly"]);
      const listed = modelHarness();
      await runModelCampaign({
        ...base,
        served: ["claude-opus-5-5", dated],
        gate: listed.gate,
        state: listed.state,
        signal: listed.controller.signal,
      });
      expect(listed.ends).toEqual(["agent_done"]);
      // A prefix is not a listing.
      const other = modelHarness();
      await runModelCampaign({
        ...base,
        served: ["claude-opus-5-5-2026"],
        gate: other.gate,
        state: other.state,
        signal: other.controller.signal,
      });
      expect(other.ends).toEqual(["spend_anomaly"]);
    });

    it("H-1: the engine child of a model Campaign is confined — a hostile one cannot open a socket to a listener of the test", async () => {
      let connections = 0;
      const listener = createServer((socket) => {
        connections += 1;
        socket.destroy();
      });
      await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
      try {
        const port = (listener.address() as { port: number }).port;
        const h = modelHarness();
        const scripted = scriptedBroker(() => DONE);
        const failed = await runModelCampaign({
          campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
          queries: "allowed",
          exclusions: EXCLUSIONS,
          gate: h.gate,
          state: h.state,
          broker: scripted.broker,
          model: "claude-opus-5-5",
          signal: h.controller.signal,
          engine: { entry: { script: HOSTILE, argv: ["hostile:connect", String(port)] }, idleMs: 600 },
        }).then(
          () => null,
          (error: Error) => error,
        );
        expect(failed).toBeInstanceOf(Error);
        expect(connections).toBe(0);
      } finally {
        await new Promise((resolve) => listener.close(resolve));
      }
    });

    it("M-1: a child that holds too much memory is killed, and the failure is named so that the Campaign can say it", async () => {
      const r = await run(() => DONE, { entry: HOSTILE, act: "hostile:allocate", idleMs: 30_000 });
      expect(r.error).toMatchObject({ name: "EngineMemoryError" });
      expect(r.sent).toHaveLength(0);
      expect(gone(r.pids[0])).toBe(true);
    });
  });

  describe("a hostile engine child", () => {
    it("that floods, speaks out of turn, hands over an oversized conversation or never answers is killed; the run fails and nothing was sent", async () => {
      for (const act of [
        "hostile:flood",
        "hostile:out-of-turn",
        "hostile:huge-transcript",
        "hostile:unknown-message",
        "hostile:silent",
      ]) {
        const r = await run(() => DONE, { entry: HOSTILE, act, idleMs: 400 });
        expect(r.error).toBeInstanceOf(Error);
        expect((r.error as Error).name).not.toBe("AbortError");
        expect(r.ends).toEqual([]);
        expect(r.sent).toHaveLength(0);
        expect(r.calls.length).toBeLessThanOrEqual(1);
        expect(gone(r.pids[0])).toBe(true);
      }
    });
  });
}
