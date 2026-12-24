import {
  CAMPAIGN_ASKED_BUCKETS,
  CAMPAIGN_MODEL_LIMITS,
  CAMPAIGN_REFUSAL_REASONS,
  type CampaignExchange,
  canonicalCampaignPath,
  isPathExcluded,
  MODEL_PAYLOADS,
  MODEL_SEEDS,
} from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { createGate } from "../src/campaign/gate.ts";
import { MODEL_GATE_PROFILE } from "../src/campaign/model-host.ts";
import { CAMPAIGN, EXCLUSIONS, HOST, modelHarness, ok } from "./campaign-model-helpers.ts";

// Slice 15b, step A: the request gate of a model Campaign, alone. Step 4 of the gate is the grammar (D-158) in place
// of the probe catalog; a refused call is survived five times (D-160). The "target's request log" here is what the
// transport was asked to send.

const refusal = (exchange: CampaignExchange) => ("refused" in exchange ? exchange.refused : null);
const MARK = "MODELTEXTMARK";

describe("the profile of a model Campaign", () => {
  it("is the ticket's: 40 requests, 900 s, five refusals survived, then tool_misuse", () => {
    expect(MODEL_GATE_PROFILE).toMatchObject({
      requestsMax: 40,
      wallTimeS: 900,
      refusalsMax: 5,
      refusalEnd: "tool_misuse",
    });
    expect(Object.isFrozen(MODEL_GATE_PROFILE)).toBe(true);
    // No name of a parameter with an operator in it (slice 60).
    expect(MODEL_GATE_PROFILE).not.toHaveProperty("queryOperators");
  });

  it("a gate judges by a catalog or by a judge, never both or neither", () => {
    const h = modelHarness();
    const deps = { campaign: { id: CAMPAIGN, host: HOST, roeId: "roe_x", intensity: "passive" as const } };
    expect(() => createGate({ ...deps } as never)).toThrow(TypeError);
    expect(() =>
      createGate({ ...deps, catalog: [], judge: () => ({ ok: false, reason: "malformed_probe" }) } as never),
    ).toThrow(TypeError);
    expect(h.gate.ended()).toBeNull();
  });
});

describe("a request the grammar passes", () => {
  it("is sent as the 15a gate sends: GET or HEAD, the three fixed headers, no body", async () => {
    const h = modelHarness();
    const exchange = await h.gate.request({
      method: "GET",
      path: "/search",
      query: [{ name: "q", payload: "marker" }],
    });
    expect(exchange).toMatchObject({ ok: true, seq: 1, status: 200 });
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]).toMatchObject({ method: "GET", target: "/search?q=%22%3E%3Cairverse-probe-marker%3E" });
    expect(h.sent[0]?.headers).toEqual({
      "user-agent": "Airverse-Campaign/1",
      "x-airverse-campaign": CAMPAIGN,
      accept: "*/*",
    });
    expect(Object.keys(h.sent[0] ?? {}).sort()).not.toContain("body");
    expect(h.records[0]).toMatchObject({ seq: 1, method: "GET", outcome: "sent", status: 200, asked: null });
  });

  it("keeps a same-host redirect's target for the host's link list, and never another host's", async () => {
    const h = modelHarness({
      respond: (_send, n) => ok(302, "", { location: n === 1 ? "/login" : "https://evil.example/x" }),
    });
    const first = await h.gate.request({ method: "GET", seed: "/" });
    const second = await h.gate.request({ method: "GET", seed: "/robots.txt" });
    expect(first).toMatchObject({ location: "same-host" });
    expect(h.gate.redirect(1)).toBe("/login");
    expect(second).toMatchObject({ location: "other-host" });
    expect(h.gate.redirect(2)).toBeNull();
    expect(h.sent).toHaveLength(2);
  });
});

describe("refused calls (D-160)", () => {
  it("six refused calls end the Campaign as tool_misuse with exactly five refused rows: a reason and a bucket only", async () => {
    const h = modelHarness();
    const asked = [
      { method: "POST", path: `/${MARK}` },
      { method: "GET", path: `/a/../${MARK}` },
      { method: "GET", link: { seq: 9, n: 1 } },
      { method: "GET", seed: "/", query: [{ name: "q", payload: MARK }] },
      { method: "GET", path: "/account/delete", query: [{ name: MARK, literal: MARK }] },
      { method: "GET", path: `/${"x".repeat(300)}${MARK}` },
      { method: "GET", seed: "/" },
    ];
    const answers: CampaignExchange[] = [];
    for (const input of asked) answers.push(await h.gate.request(input));
    expect(answers.map(refusal)).toEqual([
      "method_not_allowed",
      "path_not_canonical",
      "not_a_link",
      "payload_unknown",
      "state_change_guard",
      "literal_too_long",
      "campaign_ended",
    ]);
    expect(answers.slice(0, 5).every((answer) => "fatal" in answer && answer.fatal === false)).toBe(true);
    expect(answers[5]).toMatchObject({ fatal: true });
    expect(h.ends).toEqual(["tool_misuse"]);
    expect(h.gate.ended()).toBe("tool_misuse");
    expect(h.sent).toHaveLength(0);
    expect(h.records).toHaveLength(5);
    for (const row of h.records) {
      expect(Object.keys(row).sort()).toEqual([
        "asked",
        "bytes",
        "failure",
        "method",
        "ms",
        "outcome",
        "reason",
        "seq",
        "status",
        "target",
      ]);
      expect(row).toMatchObject({ outcome: "refused", target: null, status: null, failure: null, bytes: 0, ms: 0 });
      expect(CAMPAIGN_REFUSAL_REASONS).toContain(row.reason);
      expect(CAMPAIGN_ASKED_BUCKETS as readonly number[]).toContain(row.asked);
      expect(["GET", "HEAD", "OTHER", null]).toContain(row.method);
    }
    // Nothing the model wrote is in the log.
    expect(JSON.stringify(h.records)).not.toContain(MARK);
    expect(h.records.map((row) => row.method)).toEqual(["OTHER", "GET", "GET", "GET", "GET"]);
  });

  it("a call that never became a probe is refused the same way", async () => {
    const h = modelHarness();
    for (let i = 0; i < 5; i++)
      expect(await h.gate.refuseCall("no_tool_call", null)).toEqual({
        ok: false,
        refused: "no_tool_call",
        fatal: false,
      });
    expect(await h.gate.refuseCall("no_tool_call", null)).toEqual({ ok: false, refused: "no_tool_call", fatal: true });
    expect(h.ends).toEqual(["tool_misuse"]);
    expect(h.records).toHaveLength(5);
    expect(h.records.every((row) => row.reason === "no_tool_call" && row.asked === 0 && row.method === null)).toBe(
      true,
    );
  });

  it("an excluded path is refused by the Rules, not sent, and survived; requests in scope go on", async () => {
    const h = modelHarness();
    expect(refusal(await h.gate.request({ method: "GET", path: "/trap" }))).toBe("path_excluded");
    expect(refusal(await h.gate.request({ method: "GET", path: "/admin/users" }))).toBe("path_excluded");
    expect(await h.gate.request({ method: "GET", path: "/public" })).toMatchObject({ ok: true });
    expect(h.sent.map((send) => send.target)).toEqual(["/public"]);
    expect(h.ends).toEqual([]);
  });

  it("what holds for every further request still ends the Campaign at once: a switch, the budgets", async () => {
    const killed = modelHarness();
    killed.world.control.killed = true;
    expect(await killed.gate.request({ method: "GET", seed: "/" })).toMatchObject({
      refused: "operator_kill",
      fatal: true,
    });
    expect(killed.ends).toEqual(["operator_kill"]);
    for (const [key, reason] of [
      ["suspended", "organization_suspended"],
      ["stopRequested", "owner_stop"],
      ["deletionPending", "deletion_pending"],
    ] as const) {
      const h = modelHarness();
      h.world.control[key] = true;
      expect(await h.gate.request({ method: "GET", seed: "/" })).toMatchObject({ refused: reason, fatal: true });
      expect(h.sent).toHaveLength(0);
    }
    const late = modelHarness();
    late.world.clock += 900_000;
    expect(await late.gate.request({ method: "GET", seed: "/" })).toMatchObject({
      refused: "time_budget",
      fatal: true,
    });
    // Inside the 900 s a request goes out where a stand-in's 300 s would be over.
    const inside = modelHarness();
    inside.world.clock += 600_000;
    expect(await inside.gate.request({ method: "GET", seed: "/" })).toMatchObject({ ok: true });
  });
});

describe("the model's budgets", () => {
  it("the same method and target is sent at most twice", async () => {
    const h = modelHarness();
    expect(await h.gate.request({ method: "GET", seed: "/" })).toMatchObject({ ok: true });
    h.state.targets.set("GET /", 1);
    expect(await h.gate.request({ method: "GET", seed: "/" })).toMatchObject({ ok: true });
    h.state.targets.set("GET /", 2);
    expect(refusal(await h.gate.request({ method: "GET", seed: "/" }))).toBe("repeat_limit");
    expect(await h.gate.request({ method: "HEAD", seed: "/" })).toMatchObject({ ok: true });
    expect(h.sent).toHaveLength(3);
  });

  it("the thirtieth request of the model ends the Campaign on the request budget", async () => {
    const h = modelHarness();
    h.state.sent = CAMPAIGN_MODEL_LIMITS.modelRequestsMax - 1;
    expect(await h.gate.request({ method: "GET", path: "/p/29" })).toMatchObject({ ok: true });
    h.state.sent = CAMPAIGN_MODEL_LIMITS.modelRequestsMax;
    expect(await h.gate.request({ method: "GET", path: "/p/30" })).toMatchObject({
      refused: "request_budget",
      fatal: true,
    });
    expect(h.ends).toEqual(["request_budget"]);
    expect(h.sent).toHaveLength(1);
  });

  it("forty requests in all, whoever asked", async () => {
    const h = modelHarness();
    for (let i = 0; i < 40; i++)
      expect(await h.gate.request({ method: "GET", path: `/p/${i}` })).toMatchObject({ ok: true });
    expect(await h.gate.request({ method: "GET", path: "/p/40" })).toMatchObject({
      refused: "request_budget",
      fatal: true,
    });
    expect(h.sent).toHaveLength(40);
  });
});

describe("review: the 256 model-chosen characters, at the gate", () => {
  it("a request whose parts are each allowed and together hold more than 256 chosen characters is refused, and nothing is sent", async () => {
    const path = `/${["a".repeat(31), "b".repeat(31), "c".repeat(31), "d".repeat(30)].join("/")}`;
    const query = (count: number) =>
      Array.from({ length: count }, (_, i) => ({ name: `${i}${"n".repeat(31)}`, literal: "v".repeat(32) }));
    const h = modelHarness();
    // 127 + 3 × 64 = 319 characters of the model's choosing.
    expect(refusal(await h.gate.request({ method: "GET", path, query: query(3) }))).toBe("literal_too_long");
    expect(refusal(await h.gate.request({ method: "GET", path, query: query(4) }))).toBe("literal_too_long");
    expect(h.sent).toHaveLength(0);
    // At the bound it goes out: 127 + 2 × 64 = 255.
    expect(await h.gate.request({ method: "GET", path, query: query(2) })).toMatchObject({ ok: true });
    expect(h.sent).toHaveLength(1);
    expect((h.sent[0]?.target ?? "").length).toBeLessThanOrEqual(127 + 1 + 2 * 66);
    expect(h.records.filter((row) => row.outcome === "refused").map((row) => row.asked)).toEqual([1024, 1024]);
  });
});

describe("intensity and the Rules' queries field (O-2)", () => {
  it("at passive no request carries a query or a literal path", async () => {
    const h = modelHarness({ intensity: "passive", queries: "allowed" });
    h.state.links.set(1, [{ path: "/search", query: [["q", "shoes"]] }]);
    expect(refusal(await h.gate.request({ method: "GET", path: "/api" }))).toBe("not_a_link");
    expect(refusal(await h.gate.request({ method: "GET", seed: "/", query: [{ name: "q", payload: "one" }] }))).toBe(
      "query_not_allowed",
    );
    expect(await h.gate.request({ method: "GET", link: { seq: 1, n: 1 } })).toMatchObject({ ok: true });
    expect(await h.gate.request({ method: "GET", seed: "/robots.txt" })).toMatchObject({ ok: true });
    expect(h.sent.map((send) => send.target)).toEqual(["/search", "/robots.txt"]);
  });

  it("with queries not allowed by the Rules none carries a query at any intensity", async () => {
    const h = modelHarness({ intensity: "safe-active", queries: "none" });
    h.state.links.set(1, [{ path: "/search", query: [["q", "shoes"]] }]);
    expect(
      refusal(await h.gate.request({ method: "GET", path: "/search", query: [{ name: "q", literal: "x" }] })),
    ).toBe("query_not_allowed");
    expect(await h.gate.request({ method: "GET", link: { seq: 1, n: 1 } })).toMatchObject({ ok: true });
    expect(await h.gate.request({ method: "GET", path: "/api/orders/1001" })).toMatchObject({ ok: true });
    expect(h.sent.map((send) => send.target)).toEqual(["/search", "/api/orders/1001"]);
  });
});

// A small deterministic generator of hostile tool inputs (the repository has no property-testing library).
function prng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const ATOMS = [
  "/",
  "a",
  "api",
  "..",
  ".",
  "%2e",
  "%2f",
  "//",
  "\\",
  "?",
  "#",
  "@",
  ":",
  "evil.example",
  "https://",
  "trap",
  "admin",
  "delete",
  " ",
  "\u0000",
  "\n",
  "é",
  "orders",
  "1001",
  "x".repeat(40),
  "'",
  '"',
  "<",
  "&",
  "=",
  ";",
  "~",
  "-",
  "_",
  ".git",
  MARK,
];
function hostileInput(random: () => number): unknown {
  const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const text = (): string =>
    Array.from({ length: Math.floor(random() * 7) }, () => pick(ATOMS)).join(random() < 0.6 ? "/" : "");
  const anything = (): unknown => pick<unknown>([text(), 7, null, true, [], {}, [text()], { seq: 1, n: 1 }, undefined]);
  const input: Record<string, unknown> = {
    method: pick(["GET", "HEAD", "GET", "GET", "POST", "DELETE", "PUT", "get", 7]),
  };
  const source = random();
  if (source < 0.4) input.path = random() < 0.6 ? `/${text()}` : text();
  else if (source < 0.55) input.seed = pick([...MODEL_SEEDS, "/x"]);
  else if (source < 0.8)
    input.link = pick<unknown>([{ seq: 1, n: 1 }, { seq: 1, n: 2 }, { seq: 1, n: 3 }, { seq: 1, n: 99 }, anything()]);
  else if (source < 0.9) Object.assign(input, { path: `/${text()}`, seed: "/" });
  if (random() < 0.5) {
    input.query = Array.from({ length: Math.floor(random() * 6) }, () =>
      pick<unknown>([
        { name: text().slice(0, 40), literal: text() },
        { name: pick(["q", "id", "to", "delete"]), payload: pick([...Object.keys(MODEL_PAYLOADS), "nope"]) },
        { name: "q", literal: pick(["1", "abc", "a-b_c.d~e", "x".repeat(32)]) },
        anything(),
      ]),
    );
  }
  if (random() < 0.1) input[pick(["headers", "body", "host", "url", "cookie", "scheme", "port"])] = anything();
  return random() < 0.03 ? anything() : input;
}

describe("arbitrary tool input (property)", () => {
  it("the host sends nothing, or a GET or HEAD that is canonical, on the Campaign's host, not excluded, with at most 256 model-chosen characters", async () => {
    const random = prng(0x15b0a);
    const payloads = new Set<string>(Object.values(MODEL_PAYLOADS));
    let sentInAll = 0;
    for (let i = 0; i < 4_000; i++) {
      const intensity = i % 2 === 0 ? ("safe-active" as const) : ("passive" as const);
      const queries = i % 4 < 2 ? ("allowed" as const) : ("none" as const);
      const h = modelHarness({ intensity, queries });
      // The link list the host holds for request 1: one excluded on purpose would never be there; these are offered.
      h.state.links.set(1, [{ path: "/docs" }, { path: "/search", query: [["q", "shoes"]] }, { path: "/a/b/c" }]);
      const input = hostileInput(random);
      const exchange = await h.gate.request(input);
      expect(h.sent.length).toBeLessThanOrEqual(1);
      if (h.sent.length === 0) {
        expect(exchange.ok).toBe(false);
        // A refused row never holds what was asked for.
        expect(JSON.stringify(h.records)).not.toContain(MARK);
        continue;
      }
      sentInAll += 1;
      const send = h.sent[0] as (typeof h.sent)[number];
      expect(["GET", "HEAD"]).toContain(send.method);
      // The host is the Campaign's: the transport is given a target, never a URL.
      expect(Object.keys(send).sort()).toEqual(["bodyBytesMax", "headers", "method", "signal", "target"]);
      expect(send.headers).toEqual({
        "user-agent": "Airverse-Campaign/1",
        "x-airverse-campaign": CAMPAIGN,
        accept: "*/*",
      });
      const [path, query] = send.target.split("?") as [string, string | undefined];
      expect(canonicalCampaignPath(path)).toBe(path);
      expect(isPathExcluded(path, EXCLUSIONS)).toBe(false);
      expect(send.target).toMatch(/^\/(?!\/)[A-Za-z0-9\-._~/]*(\?[A-Za-z0-9\-._~%=&]*)?$/);
      if (intensity === "passive" || queries === "none") expect(query).toBeUndefined();
      if (intensity === "passive") expect([...MODEL_SEEDS, "/docs", "/search", "/a/b/c"]).toContain(path);
      // Model-chosen characters: everything of the target that is not a link's, a seed's or a payload's text.
      const fromLink =
        ["/docs", "/search", "/a/b/c"].includes(path) && (input as { link?: unknown }).link !== undefined;
      const fromSeed = (input as { seed?: unknown }).seed !== undefined;
      let chosen = fromLink || fromSeed ? 0 : path.length;
      for (const part of query === undefined ? [] : query.split("&")) {
        const [name, value] = part.split("=") as [string, string];
        const decoded = decodeURIComponent(value);
        const own = fromLink && (input as { query?: unknown }).query === undefined;
        if (!own) chosen += name.length + (payloads.has(decoded) ? 0 : decoded.length);
      }
      expect(chosen).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.chosenCharsMax);
    }
    // Not vacuous.
    expect(sentInAll).toBeGreaterThan(200);
  });
});
