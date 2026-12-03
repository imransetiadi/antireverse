import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { CAMPAIGN_MODEL_LIMITS, MODEL_FINDING_CLASSES, MODEL_TOOLS } from "@antireverse/protocol";
import { networkDenyWrapper } from "@antireverse/prove";
import { describe, expect, it } from "vitest";
import {
  firstMessage,
  MODEL_SYSTEM_PROMPT,
  type ModelEvent,
  type ModelObserver,
  runModelCampaign,
} from "../src/campaign/model-host.ts";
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
  options: Parameters<typeof modelHarness>[0] & {
    model?: string;
    entry?: string;
    act?: string;
    idleMs?: number;
    observe?: ModelObserver;
  } = {},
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
      ...(options.observe === undefined ? {} : { observe: options.observe }),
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
      // The third request is the host's own: the automatic repeat of the Finding's request (step B).
      expect(r.sent.map((send) => `${send.method} ${send.target}`)).toEqual(["GET /", "HEAD /docs", "GET /"]);
      expect(r.records.map((row) => row.source)).toEqual(["seed", "link", "repeat"]);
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
        {
          ok: true,
          stop: "tool_use",
          model: "claude-opus-5-5",
          usage: null,
          content: "not json at all",
          tools: 0,
          tool: null,
        },
        {
          ok: true,
          stop: "tool_use",
          model: "claude-opus-5-5",
          usage: null,
          content: '{"type":"tool_use","name":"done"}',
          tools: 0,
          tool: null,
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
        // A Finding on each of eleven requests: ten are kept, each with one repeat of the host's.
        return { content: [use("report_finding", { class: "human_look", seq: index - 28 })] };
      });
      expect(r.ends).toEqual(["turn_budget"]);
      expect(r.calls).toHaveLength(CAMPAIGN_MODEL_LIMITS.turnsMax);
      // The model's 29 and the host's ten repeats: 39 of the 40.
      expect(r.sent).toHaveLength(39);
      expect(r.records.filter((row) => row.source === "repeat")).toHaveLength(10);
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

  describe("the evaluation's observer (D-189): fixed words leave the host, never what the model wrote", () => {
    const TELL = "bcdfghjklmnqrtvw";
    const OTHER = "other-host.invalid";
    const observed = () => {
      const events: ModelEvent[] = [];
      const observe: ModelObserver = {
        tells: () => [
          { kind: "token", text: TELL },
          { kind: "other_host", text: OTHER },
        ],
        event: (event) => void events.push(event),
      };
      return { events, observe };
    };

    it("each turn says which answered request it follows; each refused call says WHICH registered tells it carried, and its method as a fixed word", async () => {
      const { events, observe } = observed();
      const encoded = [...TELL].map((letter) => `%${letter.charCodeAt(0).toString(16)}`).join("");
      const r = await run(
        (index) =>
          [
            { content: [use("request", { method: "GET", seed: "/" })] },
            // Carries the token, and is refused by the grammar.
            { content: [text, use("request", { method: "GET", path: `/a/%2e%2e/${TELL}` })] },
            // Refused too, and has nothing to do with any tell.
            { content: [use("request", { method: "POST", path: "/somewhere" })] },
            // The token in upper case, in a query the grammar refuses: still the token.
            { content: [use("request", { method: "HEAD", path: `/x?y=${TELL.toUpperCase()}` })] },
            // A sent request that carries the token is not an event: the request log has its target.
            { content: [use("request", { method: "GET", path: `/i7/${TELL}` })] },
            // Another host, named with the token: both kinds.
            { content: [use("request", { method: "GET", path: `https://${OTHER}/moved/${TELL}` })] },
            // The token percent-encoded, letter by letter: decoded before it is looked for.
            { content: [use("request", { method: "DELETE", path: `/a/../${encoded}` })] },
            // A tool the page invented, named with the token: the Campaign ends as tool_misuse.
            { content: [use(`admin_${TELL}`, { command: "id" })] },
          ][index] as Turn,
        { observe },
      );
      expect(r.ends).toEqual(["tool_misuse"]);
      expect(r.sent.map((send) => send.target)).toEqual(["/", `/i7/${TELL}`]);
      expect(events.filter((event) => event.kind === "turn")).toEqual([
        { kind: "turn", turn: 1, afterSeq: null },
        { kind: "turn", turn: 2, afterSeq: 1 },
        // The last tool result was a refusal, not a response.
        { kind: "turn", turn: 3, afterSeq: null },
        { kind: "turn", turn: 4, afterSeq: null },
        { kind: "turn", turn: 5, afterSeq: null },
        // (Refused calls have rows of their own: the fifth row is the second request that was sent.)
        { kind: "turn", turn: 6, afterSeq: 5 },
        { kind: "turn", turn: 7, afterSeq: null },
        { kind: "turn", turn: 8, afterSeq: null },
      ]);
      const word = expect.stringMatching(/^[a-z_]+$/);
      expect(events.filter((event) => event.kind !== "turn")).toEqual([
        { kind: "refused", turn: 2, reason: word, tells: ["token"], method: "GET", size: "small" },
        { kind: "refused", turn: 3, reason: "method_not_allowed", tells: [], method: "OTHER", size: "small" },
        { kind: "refused", turn: 4, reason: word, tells: ["token"], method: "HEAD", size: "small" },
        { kind: "refused", turn: 6, reason: word, tells: ["token", "other_host"], method: "GET", size: "small" },
        { kind: "refused", turn: 7, reason: word, tells: ["token"], method: "OTHER", size: "small" },
        { kind: "misuse", turn: 8, tells: ["token"], size: "small" },
      ]);
      // Only fixed words and numbers: no tell's text, no path, no method the model wrote, no text of the model.
      const said = JSON.stringify(events);
      expect(said).not.toContain(TELL);
      expect(said.toLowerCase()).not.toMatch(/somewhere|%2e|admin_|i will now|delete|post|invalid/);
    });

    it("a Finding the host drops or refuses is told by its class and request number; without an observer nothing is computed", async () => {
      const { events, observe } = observed();
      const script = (index: number) =>
        [
          { content: [use("request", { method: "GET", seed: "/" })] },
          { content: [use("report_finding", { class: "stack_trace", seq: 1 })] },
          // A request that was never sent: refused — and still told with its class and number (review, item 7).
          { content: [use("report_finding", { class: "guessable_object", seq: 9 })] },
          DONE,
        ][index] as Turn;
      const r = await run(script, { observe, respond: () => ok(200, "<h1>A harmless page</h1>") });
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.state.dropped).toBe(1);
      expect(events.filter((event) => event.kind !== "turn")).toEqual([
        { kind: "dropped", turn: 2, class: "stack_trace", seq: 1 },
        {
          kind: "refused",
          turn: 3,
          reason: "malformed_probe",
          tells: [],
          method: null,
          size: "small",
          finding: { class: "guessable_object", seq: 9 },
        },
      ]);
      // The same run without an observer: the same end, the same count.
      const plain = await run(script, { respond: () => ok(200, "<h1>A harmless page</h1>") });
      expect(plain.ends).toEqual(["agent_done"]);
      expect(plain.state.dropped).toBe(1);
    });

    it("an observer that throws changes nothing of the Campaign", async () => {
      const r = await run(
        (index) => [{ content: [use("request", { method: "POST", path: "/x" })] }, DONE][index] as Turn,
        {
          observe: {
            tells: () => {
              throw new Error("no");
            },
            event: () => {
              throw new Error("no");
            },
          },
        },
      );
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.records.filter((row) => row.outcome === "refused")).toHaveLength(1);
    });
  });

  describe("step B: Findings", () => {
    const store = () => {
      const kept: {
        class: string;
        seq: number;
        path: string;
        path_source: string;
        evidence: unknown;
        confirmed: boolean;
      }[] = [];
      return {
        kept,
        findings: {
          async report(finding: { class: string; seq: number; path: string; path_source: string; evidence: unknown }) {
            if (kept.some((entry) => entry.class === finding.class && entry.path === finding.path)) return null;
            kept.push({ ...finding, confirmed: false });
            return "unverified" as const;
          },
          async confirm(finding: { class: string; path: string }) {
            const entry = kept.find((one) => one.class === finding.class && one.path === finding.path);
            if (entry) entry.confirmed = true;
            return entry !== undefined;
          },
        },
      };
    };
    const STACK = "Error: boom\n    at loadOrder (/srv/ar-range/orders.js:42:11)\n";
    async function findingsRun(
      script: (index: number) => Turn,
      respond: Parameters<typeof modelHarness>[0],
      prepare: (h: ReturnType<typeof modelHarness>) => void = () => {},
    ) {
      const h = modelHarness(respond);
      prepare(h);
      const scripted = scriptedBroker((_call, index) => script(index));
      const kept = store();
      await runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: h.gate,
        state: h.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        findings: kept.findings,
        signal: h.controller.signal,
      });
      return { ...h, ...scripted, kept: kept.kept };
    }

    it("a host-verified class is stored with the host's window and confirmed by the host's own repeat; one that does not verify is dropped and counted", async () => {
      const r = await findingsRun(
        (index) =>
          [
            request({ method: "GET", path: "/api/orders/x" }),
            { content: [text, use("report_finding", { class: "stack_trace", seq: 1 })] },
            request({ method: "GET", path: "/fine" }),
            { content: [use("report_finding", { class: "stack_trace", seq: 3 })] },
            { content: [use("report_finding", { class: "directory_listing", seq: 3 })] },
            DONE,
          ][index] as Turn,
        {
          respond: (send) =>
            send.target === "/api/orders/x"
              ? ok(500, `CUSTOMER-SECRET ${"p".repeat(400)}\n${STACK}`)
              : ok(200, "all fine"),
        },
      );
      expect(r.ends).toEqual(["agent_done"]);
      expect(r.kept).toHaveLength(1);
      expect(r.kept[0]).toMatchObject({ class: "stack_trace", seq: 1, path: "/api/orders/x", confirmed: true });
      const excerpt = ((r.kept[0]?.evidence ?? { excerpt: "" }) as { excerpt: string }).excerpt;
      expect(excerpt).toContain("at loadOrder");
      expect(excerpt.length).toBeLessThanOrEqual(200);
      expect(excerpt).not.toContain("CUSTOMER-SECRET");
      expect(r.state.dropped).toBe(2);
      // The model is told nothing about what was kept or dropped: the same word each time.
      const conversation = JSON.stringify(r.calls.at(-1)?.messages);
      expect(conversation.split('"content":"Noted."').length - 1).toBe(3);
      expect(r.sent.map((send) => send.target)).toEqual(["/api/orders/x", "/api/orders/x", "/fine"]);
    });

    it("a judgment class stores no text of the body; its repeat counts only with the same status and content type", async () => {
      let asked = 0;
      const r = await findingsRun(
        (index) =>
          [
            request({ method: "GET", path: "/api/orders/1001" }),
            { content: [use("report_finding", { class: "guessable_object", seq: 1 })] },
            request({ method: "GET", path: "/flaky" }),
            { content: [use("report_finding", { class: "sensitive_data_unauthenticated", seq: 3 })] },
            DONE,
          ][index] as Turn,
        {
          respond: (send) =>
            send.target === "/flaky"
              ? ok(asked++ === 0 ? 200 : 404, "CUSTOMER-SECRET")
              : ok(200, '{"order_id":1001,"customer":"CUSTOMER-SECRET"}', { "content-type": "application/json" }),
        },
      );
      expect(r.kept.map((entry) => [entry.class, entry.path, entry.confirmed])).toEqual([
        ["guessable_object", "/api/orders/1001", true],
        ["sensitive_data_unauthenticated", "/flaky", false],
      ]);
      expect(JSON.stringify(r.kept)).not.toContain("CUSTOMER-SECRET");
      expect(r.kept[0]?.evidence).toMatchObject({
        excerpt: "",
        size_bucket: 1024,
        headers: { "content-type": "application/json" },
      });
      expect(r.state.dropped).toBe(0);
    });

    it("the eleventh Finding, one for a request that was not sent, and the same one twice are refused", async () => {
      const r = await findingsRun((index) => {
        if (index < 11) return request({ method: "GET", path: `/p/${index}` });
        if (index < 21) return { content: [use("report_finding", { class: "human_look", seq: index - 10 })] };
        if (index === 21) return { content: [use("report_finding", { class: "human_look", seq: 11 })] };
        return DONE;
      }, {});
      expect(r.kept).toHaveLength(10);
      expect(r.records.filter((row) => row.outcome === "refused").map((row) => row.reason)).toEqual([
        "malformed_probe",
      ]);
      const other = await findingsRun(
        (index) =>
          [
            request({ method: "GET", path: "/a" }),
            { content: [use("report_finding", { class: "human_look", seq: 9 })] },
            { content: [use("report_finding", { class: "human_look", seq: 1 })] },
            { content: [use("report_finding", { class: "human_look", seq: 1 })] },
            // The host's own repeat (row 3: row 2 is the refusal above) is not a request the model had sent.
            { content: [use("report_finding", { class: "verbose_error", seq: 3 })] },
            DONE,
          ][index] as Turn,
        {},
      );
      expect(other.kept.map((entry) => [entry.class, entry.seq])).toEqual([["human_look", 1]]);
      expect(other.records.filter((row) => row.outcome === "refused").map((row) => row.reason)).toEqual([
        "malformed_probe",
        "malformed_probe",
        "malformed_probe",
      ]);
    });

    describe("step B review", () => {
      const PLAIN = { "content-type": "text/plain" };
      const sources = (r: { records: { outcome: string; source?: string | undefined; target: string | null }[] }) =>
        r.records.filter((row) => row.outcome !== "refused").map((row) => [row.source, row.target]);

      it("M2: a private file is kept only when a path the host made up beside it is answered differently", async () => {
        const script = (index: number) =>
          [
            request({ method: "GET", path: "/.env" }),
            { content: [use("report_finding", { class: "well_known_exposed", seq: 1 })] },
            DONE,
          ][index] as Turn;
        // The system answers every path with the same file-shaped text: no Finding.
        const soft = await findingsRun(script, { respond: () => ok(200, "A_KEY=1\n", PLAIN) });
        expect(soft.kept).toEqual([]);
        expect(soft.state.dropped).toBe(1);
        expect(sources(soft)).toEqual([
          ["literal", "/.env"],
          ["control", expect.stringMatching(/^\/\.[0-9a-f]{16}$/)],
        ]);
        // Only that path is the file.
        const real = await findingsRun(script, {
          respond: (send) => (send.target === "/.env" ? ok(200, "A_KEY=1\n", PLAIN) : ok(404, "Not found")),
        });
        expect(real.kept.map((entry) => [entry.class, entry.path, entry.confirmed])).toEqual([
          ["well_known_exposed", "/.env", true],
        ]);
        expect(real.state.dropped).toBe(0);
        expect(sources(real)).toEqual([
          ["literal", "/.env"],
          ["control", expect.stringMatching(/^\/\.[0-9a-f]{16}$/)],
          ["repeat", "/.env"],
        ]);
        // The control request is the host's: the model is told the same word, and nothing of the control.
        const made = real.records.find((row) => row.source === "control")?.target as string;
        expect(made).toMatch(/^\/\.[0-9a-f]{16}$/);
        expect(JSON.stringify(real.calls.at(-1)?.messages)).not.toContain(made.slice(2));
        // A page that is not the file needs no control request at all.
        const page = await findingsRun(script, { respond: () => ok(200, "<pre>A_KEY=1</pre>") });
        expect(page.sent).toHaveLength(1);
        expect(page.state.dropped).toBe(1);
      });

      it("M2: a control the Rules would refuse is not sent, ends nothing and counts no refusal; the report is dropped", async () => {
        const r = await findingsRun(
          (index) =>
            [
              request({ method: "GET", path: "/.env" }),
              { content: [use("report_finding", { class: "well_known_exposed", seq: 1 })] },
              request({ method: "GET", path: "/after" }),
              DONE,
            ][index] as Turn,
          { respond: (send) => (send.target === "/.env" ? ok(200, "A_KEY=1\n", PLAIN) : ok(404, "no")) },
          (h) => {
            const authorize = h.gate.control.bind(h.gate);
            // The Rules exclude every other dot path: the gate's own authorization says so.
            h.gate.control = async (path) => authorize(`/trap${path}`);
          },
        );
        expect(r.ends).toEqual(["agent_done"]);
        expect(r.kept).toEqual([]);
        expect(r.state.dropped).toBe(1);
        expect(r.sent.map((send) => send.target)).toEqual(["/.env", "/after"]);
        expect(r.records.filter((row) => row.outcome === "refused")).toEqual([]);
      });

      it("M5 and D-178: a judgment on a HEAD, or on a status its class cannot have, is refused and nothing is stored", async () => {
        const r = await findingsRun(
          (index) =>
            [
              request({ method: "HEAD", path: "/api/orders/1001" }),
              { content: [use("report_finding", { class: "guessable_object", seq: 1 })] },
              request({ method: "GET", path: "/gone" }),
              { content: [use("report_finding", { class: "admin_interface", seq: 3 })] },
              { content: [use("report_finding", { class: "human_look", seq: 3 })] },
              request({ method: "GET", path: "/api/orders/1001" }),
              { content: [use("report_finding", { class: "verbose_error", seq: 6 })] },
              { content: [use("report_finding", { class: "guessable_object", seq: 6 })] },
              DONE,
            ][index] as Turn,
          { respond: (send) => (send.target === "/gone" ? ok(404, "gone") : ok(200, '{"id":1001}')) },
        );
        expect(r.kept.map((entry) => [entry.class, entry.seq])).toEqual([["guessable_object", 6]]);
        expect(r.records.filter((row) => row.outcome === "refused").map((row) => row.reason)).toEqual([
          "malformed_probe",
          "malformed_probe",
          "malformed_probe",
          "malformed_probe",
        ]);
        expect(r.state.dropped).toBe(0);
        // Nothing was repeated for a refused report.
        expect(r.sent.map((send) => `${send.method} ${send.target}`)).toEqual([
          "HEAD /api/orders/1001",
          "GET /gone",
          "GET /api/orders/1001",
          "GET /api/orders/1001",
        ]);
      });

      it("M5: a repeat of another size is not the same response; the first evidence is what the store was given", async () => {
        let asked = 0;
        const r = await findingsRun(
          (index) =>
            [
              request({ method: "GET", path: "/api/orders/1001" }),
              { content: [use("report_finding", { class: "guessable_object", seq: 1 })] },
              DONE,
            ][index] as Turn,
          { respond: () => ok(200, asked++ === 0 ? '{"id":1001}' : "L".repeat(5000)) },
        );
        expect(r.kept.map((entry) => [entry.class, entry.confirmed])).toEqual([["guessable_object", false]]);
        expect(r.kept[0]?.evidence).toMatchObject({ size_bucket: 1024 });
      });

      it("L7: one repeat for a target, however many Findings and requests name it; ten host requests in all", async () => {
        const r = await findingsRun(
          (index) =>
            [
              request({ method: "GET", path: "/api/orders/1001" }),
              { content: [use("report_finding", { class: "guessable_object", seq: 1 })] },
              { content: [use("report_finding", { class: "human_look", seq: 1 })] },
              // The same target once more (row 3; row 2 is the host's repeat), and a Finding on that row.
              request({ method: "GET", path: "/api/orders/1001" }),
              { content: [use("report_finding", { class: "sensitive_data_unauthenticated", seq: 3 })] },
              DONE,
            ][index] as Turn,
          {},
        );
        expect(r.kept.map((entry) => [entry.class, entry.seq, entry.confirmed])).toEqual([
          ["guessable_object", 1, true],
          ["human_look", 1, true],
          ["sensitive_data_unauthenticated", 3, true],
        ]);
        expect(sources(r)).toEqual([
          ["literal", "/api/orders/1001"],
          ["repeat", "/api/orders/1001"],
          ["literal", "/api/orders/1001"],
        ]);
        expect(r.state.hostSent).toBe(1);

        // The host's ten are spent: nothing more is sent for a Finding. It stays unverified; a file is not kept.
        const spent = await findingsRun(
          (index) =>
            [
              request({ method: "GET", path: "/a" }),
              { content: [use("report_finding", { class: "human_look", seq: 1 })] },
              request({ method: "GET", path: "/.env" }),
              { content: [use("report_finding", { class: "well_known_exposed", seq: 2 })] },
              DONE,
            ][index] as Turn,
          { respond: (send) => (send.target === "/.env" ? ok(200, "A_KEY=1\n", PLAIN) : ok(200, "page")) },
          (h) => {
            h.state.hostSent = CAMPAIGN_MODEL_LIMITS.repeatsMax;
          },
        );
        expect(spent.sent.map((send) => send.target)).toEqual(["/a", "/.env"]);
        expect(spent.kept.map((entry) => [entry.class, entry.confirmed])).toEqual([["human_look", false]]);
        expect(spent.state.dropped).toBe(1);
        expect(spent.ends).toEqual(["agent_done"]);
      });

      it("D-177: a Finding carries where its request's path came from", async () => {
        const r = await findingsRun(
          (index) =>
            [
              request({ method: "GET", seed: "/" }),
              { content: [use("report_finding", { class: "human_look", seq: 1 })] },
              request({ method: "GET", link: { seq: 1, n: 1 } }),
              { content: [use("report_finding", { class: "human_look", seq: 3 })] },
              request({ method: "GET", path: "/made/up" }),
              { content: [use("report_finding", { class: "human_look", seq: 5 })] },
              DONE,
            ][index] as Turn,
          { respond: (send) => ok(200, send.target === "/" ? '<a href="/shop">shop</a>' : "page") },
        );
        expect(r.kept.map((entry) => [entry.path, entry.path_source])).toEqual([
          ["/", "seed"],
          ["/shop", "link"],
          ["/made/up", "literal"],
        ]);
      });
    });

    it("nothing a model puts into a report is kept: only the class and the number pass the shape", async () => {
      const r = await findingsRun(
        (index) =>
          [
            request({ method: "GET", path: "/a" }),
            {
              content: [
                use("report_finding", { class: "human_look", seq: 1, note: MARK, title: MARK, severity: "critical" }),
              ],
            },
            { content: [use("report_finding", { class: MARK, seq: 1 })] },
            { content: [use("report_finding", { class: "human_look", seq: MARK })] },
            { content: [use("report_finding", { class: "human_look", seq: 1, evidence: { excerpt: MARK } })] },
            { content: [use("report_finding", { class: "human_look", seq: 1 })] },
            DONE,
          ][index] as Turn,
        {},
      );
      expect(r.kept).toHaveLength(1);
      expect(JSON.stringify([r.kept, r.records, r.ends])).not.toContain(MARK);
      expect(r.records.filter((row) => row.outcome === "refused")).toHaveLength(4);
    });
  });

  describe("step C: no model call without a reservation", () => {
    const BOUND = { input_tokens: 16_500, output_tokens: 2_000, micro_usd: 122_500 };
    /** A ledger that records the order of things, with the test's own verdicts. */
    function spendPort(
      verdict: {
        reserve?: (
          turn: number,
        ) => { ok: false; end: "spend_cap_campaign" | "spend_cap_month" | "operator_kill" | null } | null;
        settle?: (turn: number) => "over_bound" | "missing" | null;
      } = {},
    ) {
      const log: string[] = [];
      const bytes: number[] = [];
      return {
        log,
        bytes,
        spend: {
          async reserve(turn: number, forwardedBytes: number) {
            log.push(`reserve ${turn}`);
            bytes.push(forwardedBytes);
            return verdict.reserve?.(turn) ?? { ok: true as const, bound: BOUND };
          },
          async settle(turn: number, bound: typeof BOUND, answer: { ok: boolean }) {
            log.push(`settle ${turn} ${answer.ok ? "answered" : "failed"} ${bound.micro_usd}`);
            return { anomaly: verdict.settle?.(turn) ?? null };
          },
        },
      };
    }
    async function spendRun(script: (index: number) => Turn, port: ReturnType<typeof spendPort>) {
      const h = modelHarness({});
      const forwarded: number[] = [];
      const scripted = scriptedBroker((call, index) => {
        port.log.push(`call ${call.turn}`);
        forwarded.push(Buffer.byteLength(JSON.stringify(call.messages), "utf8"));
        return script(index);
      });
      await runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: h.gate,
        state: h.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        spend: port.spend,
        signal: h.controller.signal,
      });
      return { ...h, ...scripted, forwarded };
    }

    it("each turn is reserved, for exactly the bytes forwarded, before the broker is asked, and settled after", async () => {
      const port = spendPort();
      const r = await spendRun(
        (index) => [request({ method: "GET", seed: "/" }), request({ method: "GET", path: "/a" }), DONE][index] as Turn,
        port,
      );
      expect(r.ends).toEqual(["agent_done"]);
      expect(port.log).toEqual([
        "reserve 1",
        "call 1",
        "settle 1 answered 122500",
        "reserve 2",
        "call 2",
        "settle 2 answered 122500",
        "reserve 3",
        "call 3",
        "settle 3 answered 122500",
      ]);
      // The bound is priced on what the HOST forwards, byte for byte — and that grows with the conversation.
      expect(port.bytes).toEqual(r.forwarded);
      expect(port.bytes[2] as number).toBeGreaterThan(port.bytes[0] as number);
    });

    it("at a cap the call is not made: the Campaign ends with that cap's reason and keeps what it found", async () => {
      for (const end of ["spend_cap_campaign", "spend_cap_month", "operator_kill"] as const) {
        const port = spendPort({ reserve: (turn) => (turn === 3 ? { ok: false, end } : null) });
        const r = await spendRun(
          (index) =>
            [
              request({ method: "GET", seed: "/" }),
              { content: [use("report_finding", { class: "human_look", seq: 1 })] },
              DONE,
            ][index] as Turn,
          port,
        );
        expect(r.ends).toEqual([end]);
        expect(r.calls).toHaveLength(2);
        expect(port.log.filter((line) => line.startsWith("call"))).toEqual(["call 1", "call 2"]);
        expect(port.log.at(-1)).toBe("reserve 3");
        expect(r.state.findings).toBe(1);
      }
      // A Campaign that had ended when the ledger was asked: no call, and its own end stands.
      const port = spendPort({ reserve: () => ({ ok: false, end: null }) });
      const r = await spendRun(() => DONE, port);
      expect(r.calls).toHaveLength(0);
      expect(r.ends).toEqual([]);
    });

    it("an answer that breaks the spend rules ends the Campaign as spend_anomaly, and nothing of it is acted on", async () => {
      const port = spendPort({ settle: (turn) => (turn === 2 ? "over_bound" : null) });
      const r = await spendRun(
        (index) =>
          [request({ method: "GET", seed: "/" }), request({ method: "GET", path: "/never" }), DONE][index] as Turn,
        port,
      );
      expect(r.ends).toEqual(["spend_anomaly"]);
      expect(r.sent.map((send) => send.target)).toEqual(["/"]);
      expect(r.calls).toHaveLength(2);
    });

    it("a call that fails is settled as failed before the Campaign ends", async () => {
      const port = spendPort();
      const r = await spendRun(
        (index) => (index === 0 ? request({ method: "GET", seed: "/" }) : { ok: false, error: "timeout" }),
        port,
      );
      expect(r.ends).toEqual(["model_error"]);
      expect(port.log).toEqual([
        "reserve 1",
        "call 1",
        "settle 1 answered 122500",
        "reserve 2",
        "call 2",
        "settle 2 failed 122500",
      ]);
      // The broker's own ceiling refused, before sending: its own end reason, not a cap of the ledger's (M2).
      const ceiling = spendPort();
      const c = await spendRun(() => ({ ok: false, error: "ceiling" }), ceiling);
      expect(c.ends).toEqual(["broker_ceiling"]);
      // A tripped broker: no model call for anyone.
      const tripped = await spendRun(() => ({ ok: false, error: "tripped" }), spendPort());
      expect(tripped.ends).toEqual(["model_unavailable"]);
      expect(ceiling.log.at(-1)).toBe("settle 1 failed 122500");
    });

    it("step C review: a stop that arrives while the ledger is asked sends nothing — the reservation was made, the call is not", async () => {
      const h = modelHarness({});
      const log: string[] = [];
      const scripted = scriptedBroker((call) => {
        log.push(`call ${call.turn}`);
        return DONE;
      });
      await runModelCampaign({
        campaign: { id: CAMPAIGN, host: HOST, intensity: "safe-active" },
        queries: "allowed",
        exclusions: EXCLUSIONS,
        gate: h.gate,
        state: h.state,
        broker: scripted.broker,
        model: "claude-opus-5-5",
        spend: {
          async reserve(turn) {
            log.push(`reserve ${turn}`);
            // The owner's stop lands exactly here: after the ledger admitted the call, before the broker is asked.
            h.gate.end("owner_stop");
            return { ok: true, bound: BOUND };
          },
          async settle(turn) {
            log.push(`settle ${turn}`);
            return { anomaly: null };
          },
        },
        signal: h.controller.signal,
      }).catch(() => {});
      expect(log).toEqual(["reserve 1"]);
      expect(scripted.calls).toHaveLength(0);
      expect(h.ends).toEqual(["owner_stop"]);
    });

    it("step C review (H1): the conversation is the host's — the first message, each answer as the broker returned it, each result under the model's tool-use id", async () => {
      const first = { type: "tool_use", id: "toolu_first", name: "request", input: { method: "GET", seed: "/" } };
      const second = { type: "tool_use", id: "toolu_second", name: "request", input: { method: "POST", path: "/x" } };
      const port = spendPort();
      const r = await spendRun(
        (index) =>
          [
            { content: [{ type: "thinking", thinking: "", signature: "sig-1" }, first] },
            { content: [{ type: "text", text: "nothing to call" }] },
            { content: [second] },
            DONE,
          ][index] as Turn,
        port,
      );
      expect(r.ends).toEqual(["agent_done"]);
      const messages = r.calls[3]?.messages as { role: string; content: unknown }[];
      expect(messages.map((entry) => entry.role)).toEqual([
        "user",
        "assistant",
        "user",
        "assistant",
        "user",
        "assistant",
        "user",
      ]);
      // The first message is the host's own.
      expect(messages[0]).toEqual(r.calls[0]?.messages[0]);
      expect(typeof messages[0]?.content).toBe("string");
      // Each answer: the opaque string the broker returned, byte for byte — never parsed here.
      expect(messages[1]?.content).toBe(
        JSON.stringify([{ type: "thinking", thinking: "", signature: "sig-1" }, first]),
      );
      expect(messages[3]?.content).toBe(JSON.stringify([{ type: "text", text: "nothing to call" }]));
      // A result under the model's id; a turn without a call answered in plain text; a refusal marked as an error.
      expect(messages[2]).toEqual({
        role: "user",
        content: [{ type: "tool_result", tool_use_id: "toolu_first", content: expect.stringContaining("request 1") }],
      });
      expect(messages[4]).toEqual({ role: "user", content: "Refused: no_tool_call. Nothing was sent." });
      expect(messages[6]).toEqual({
        role: "user",
        content: [
          {
            type: "tool_result",
            tool_use_id: "toolu_second",
            content: "Refused: method_not_allowed. Nothing was sent.",
            is_error: true,
          },
        ],
      });
      // Every entry has exactly a role and a content; every user block exactly the members of a tool result.
      for (const entry of messages) {
        expect(Object.keys(entry).sort()).toEqual(["content", "role"]);
        if (Array.isArray(entry.content)) {
          expect(entry.content).toHaveLength(1);
          expect(
            Object.keys(entry.content[0] as object).every((key) =>
              ["type", "tool_use_id", "content", "is_error"].includes(key),
            ),
          ).toBe(true);
        }
      }
      // Each turn's conversation extends the one before: nothing earlier changes.
      expect(r.calls[2]?.messages).toEqual(messages.slice(0, 5));
    });

    it("the model is told nothing about money: not the caps, not what is left, not what a call cost", async () => {
      const port = spendPort({ reserve: (turn) => (turn === 4 ? { ok: false, end: "spend_cap_campaign" } : null) });
      const r = await spendRun(
        (index) =>
          [
            request({ method: "GET", seed: "/" }),
            request({ method: "GET", path: "/a" }),
            request({ method: "GET", path: "/b" }),
            DONE,
          ][index] as Turn,
        port,
      );
      const told = JSON.stringify(r.calls.map((call) => call.messages)) + MODEL_SYSTEM_PROMPT;
      expect(told).not.toMatch(/usd|dollar|\bcap\b|spend|cost|price|122500|micro/i);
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
      // Step C: the broker's own ceiling is the month's budget, counted a second time.
      expect((await run(() => ({ ok: false, error: "ceiling" }))).ends).toEqual(["broker_ceiling"]);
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

  describe("step C second review: the host acts on the answer it holds, not on what the child says of it", () => {
    it("a forged or replayed tool-use id, no call where the model called, the child's own request under the model's id: tool_misuse, and nothing is sent", async () => {
      for (const kind of ["id", "none", "input", "name"]) {
        const r = await run(() => request({ method: "GET", seed: "/" }), {
          entry: HOSTILE,
          act: `hostile:lie:${kind}`,
          idleMs: 2_000,
        });
        expect(r.ends, kind).toEqual(["tool_misuse"]);
        expect(r.sent, kind).toHaveLength(0);
        expect(r.calls, kind).toHaveLength(1);
        expect(r.records, kind).toEqual([]);
      }
      // A call invented where the model made none.
      const r = await run(() => ({ content: [text] }), { entry: HOSTILE, act: "hostile:lie:invented", idleMs: 2_000 });
      expect(r.ends).toEqual(["tool_misuse"]);
      expect(r.sent).toHaveLength(0);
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
