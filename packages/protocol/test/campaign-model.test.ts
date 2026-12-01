import { describe, expect, it } from "vitest";
import {
  CAMPAIGN_END_REASONS,
  CAMPAIGN_LIMITS,
  CAMPAIGN_REFUSAL_REASONS,
  campaignRequestTarget,
  FATAL_CAMPAIGN_REFUSALS,
  statusOfEndReason,
} from "../src/campaign.ts";
import {
  CAMPAIGN_MODEL_LIMITS,
  type HeldLink,
  MODEL_FINDING_CLASSES,
  MODEL_PAYLOADS,
  MODEL_REFUSAL_REASONS,
  MODEL_SEEDS,
  MODEL_STATE_CHANGE_WORDS,
  MODEL_TOOLS,
  type ModelHeld,
  modelChosenChars,
  modelEngineTag,
  modelRequestProbe,
  modelToolCall,
} from "../src/campaign-model.ts";

// Slice 15b, step A: what a model may ask for (D-158). `modelRequestProbe` is the whole grammar: a pure function from
// a tool input and what the host holds to a 15a probe or a refusal reason. Nothing here sends anything.

const links = (entries: Record<number, HeldLink[]>): ModelHeld["links"] =>
  new Map(Object.entries(entries).map(([seq, list]) => [Number(seq), list]));
const held = (over: Partial<ModelHeld> = {}): ModelHeld => ({
  intensity: "safe-active",
  queries: "allowed",
  links: links({ 2: [{ path: "/docs" }, { path: "/search", query: [["q", "shoes"]] }] }),
  ...over,
});

describe("the limits of a model Campaign (O-5) are fixed in code", () => {
  it("has the ticket's budgets", () => {
    expect(CAMPAIGN_MODEL_LIMITS).toMatchObject({
      requestsMax: 40,
      modelRequestsMax: 29,
      turnsMax: 40,
      wallTimeS: 900,
      findingsMax: 10,
      refusalsMax: 5,
      maxTokens: 2000,
      toolResultBytesMax: 6000,
      linksMax: 20,
      linkMax: 100,
      literalPathMax: 128,
      segmentMax: 32,
      queryParamsMax: 4,
      queryNameMax: 32,
      queryLiteralMax: 32,
      chosenCharsMax: 256,
      sameTargetMax: 2,
    });
    expect(Object.isFrozen(CAMPAIGN_MODEL_LIMITS)).toBe(true);
    expect(CAMPAIGN_MODEL_LIMITS.requestsMax).toBeLessThanOrEqual(CAMPAIGN_LIMITS.requestsMax);
  });

  it("names three tools, four seeds, nine payloads and twelve classes", () => {
    expect(MODEL_TOOLS.map((tool) => tool.name)).toEqual(["request", "report_finding", "done"]);
    expect(MODEL_SEEDS).toEqual(["/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]);
    expect(Object.keys(MODEL_PAYLOADS)).toEqual([
      "marker",
      "canary",
      "zero",
      "one",
      "minus_one",
      "single_quote",
      "double_quote",
      "true",
      "false",
    ]);
    expect(MODEL_PAYLOADS.canary).toMatch(/^https:\/\/[a-z0-9.-]+\.invalid\//);
    expect(MODEL_FINDING_CLASSES).toHaveLength(12);
    // Strict tools: every schema is a closed object.
    for (const tool of MODEL_TOOLS)
      expect(tool.input_schema).toMatchObject({ type: "object", additionalProperties: false });
  });

  it("the engine tag names the model", () => {
    expect(modelEngineTag("claude-opus-5-5")).toEqual({ name: "model", version: "1", model: "claude-opus-5-5" });
  });
});

describe("new reasons (step A)", () => {
  it("end reasons and their statuses", () => {
    for (const reason of [
      "agent_done",
      "turn_budget",
      "tool_misuse",
      "model_refusal",
      "model_error",
      "model_unavailable",
      "spend_cap_campaign",
      "spend_cap_month",
      "spend_anomaly",
    ] as const) {
      expect(CAMPAIGN_END_REASONS).toContain(reason);
    }
    expect(statusOfEndReason("agent_done", true)).toBe("completed");
    // D-168: out of turns is a budget like the others.
    expect(statusOfEndReason("turn_budget", true)).toBe("failed");
    expect(statusOfEndReason("tool_misuse", true)).toBe("failed");
    expect(statusOfEndReason("model_unavailable", true)).toBe("failed");
    expect(statusOfEndReason("model_refusal", true)).toBe("failed");
  });

  it("refusal reasons of the grammar are known and none of them is fatal on its own", () => {
    expect(MODEL_REFUSAL_REASONS).toEqual([
      "not_a_link",
      "literal_too_long",
      "query_not_allowed",
      "payload_unknown",
      "repeat_limit",
      "state_change_guard",
      "no_tool_call",
    ]);
    for (const reason of MODEL_REFUSAL_REASONS) {
      expect(CAMPAIGN_REFUSAL_REASONS).toContain(reason);
      expect(FATAL_CAMPAIGN_REFUSALS as readonly string[]).not.toContain(reason);
    }
  });
});

describe("modelToolCall: the shape of a tool call", () => {
  it("accepts the three tools and nothing else", () => {
    expect(modelToolCall({ name: "done", input: {} })).toEqual({ ok: true, name: "done" });
    expect(modelToolCall({ name: "report_finding", input: { class: "stack_trace", seq: 3 } })).toEqual({
      ok: true,
      name: "report_finding",
      finding: { class: "stack_trace", seq: 3 },
    });
    expect(modelToolCall({ name: "request", input: { method: "GET", seed: "/" } })).toMatchObject({
      ok: true,
      name: "request",
    });
    expect(modelToolCall({ name: "shell", input: {} })).toEqual({ ok: false, unknown: true });
    expect(modelToolCall({ name: "done", input: { note: "x" } })).toEqual({ ok: false, unknown: false });
    expect(modelToolCall({ name: "report_finding", input: { class: "rce", seq: 1 } })).toEqual({
      ok: false,
      unknown: false,
    });
    expect(modelToolCall(null)).toEqual({ ok: false, unknown: true });
    expect(modelToolCall({ name: 7, input: {} })).toEqual({ ok: false, unknown: true });
  });
});

describe("modelRequestProbe: the three sources", () => {
  it("a seed", () => {
    expect(modelRequestProbe({ method: "GET", seed: "/robots.txt" }, held())).toEqual({
      ok: true,
      probe: { method: "GET", path: "/robots.txt" },
      source: "seed",
      chosen: 0,
    });
    expect(modelRequestProbe({ method: "GET", seed: "/admin" }, held())).toEqual({
      ok: false,
      reason: "malformed_probe",
    });
  });

  it("a link the host extracted, by number, with the link's own query when queries are allowed", () => {
    expect(modelRequestProbe({ method: "HEAD", link: { seq: 2, n: 1 } }, held())).toEqual({
      ok: true,
      probe: { method: "HEAD", path: "/docs" },
      source: "link",
      chosen: 0,
    });
    expect(modelRequestProbe({ method: "GET", link: { seq: 2, n: 2 } }, held())).toEqual({
      ok: true,
      probe: { method: "GET", path: "/search", query: { q: "shoes" } },
      source: "link",
      chosen: 0,
    });
    for (const link of [
      { seq: 2, n: 3 },
      { seq: 2, n: 0 },
      { seq: 9, n: 1 },
    ]) {
      expect(modelRequestProbe({ method: "GET", link }, held())).toEqual({ ok: false, reason: "not_a_link" });
    }
  });

  it("a literal path: canonical, at most 128 characters, segments of at most 32", () => {
    expect(modelRequestProbe({ method: "GET", path: "/api/orders/1001" }, held())).toEqual({
      ok: true,
      probe: { method: "GET", path: "/api/orders/1001" },
      source: "literal",
      chosen: 16,
    });
    expect(modelRequestProbe({ method: "GET", path: `/${"a".repeat(33)}` }, held())).toEqual({
      ok: false,
      reason: "literal_too_long",
    });
    expect(modelRequestProbe({ method: "GET", path: `/${"a/".repeat(64)}b` }, held())).toEqual({
      ok: false,
      reason: "literal_too_long",
    });
    for (const path of [
      "//evil.example/x",
      "/a/../b",
      "/a%2fb",
      "https://evil.example/",
      "/a?b=1",
      "/a#b",
      "/a\\b",
      "a",
      "/a/./b",
      "/a b",
    ]) {
      expect(modelRequestProbe({ method: "GET", path }, held())).toEqual({ ok: false, reason: "path_not_canonical" });
    }
  });

  it("exactly one source, a known method, and no other member", () => {
    expect(modelRequestProbe({ method: "GET" }, held())).toEqual({ ok: false, reason: "malformed_probe" });
    expect(modelRequestProbe({ method: "GET", seed: "/", path: "/x" }, held())).toEqual({
      ok: false,
      reason: "malformed_probe",
    });
    expect(modelRequestProbe({ method: "GET", seed: "/", headers: { a: "b" } }, held())).toEqual({
      ok: false,
      reason: "malformed_probe",
    });
    expect(modelRequestProbe({ method: "GET", seed: "/", body: "x" }, held())).toEqual({
      ok: false,
      reason: "malformed_probe",
    });
    expect(modelRequestProbe({ method: "POST", seed: "/" }, held())).toEqual({
      ok: false,
      reason: "method_not_allowed",
    });
    expect(modelRequestProbe({ method: "DELETE", path: "/x" }, held())).toEqual({
      ok: false,
      reason: "method_not_allowed",
    });
    expect(modelRequestProbe("GET /", held())).toEqual({ ok: false, reason: "malformed_probe" });
  });
});

describe("modelRequestProbe: queries", () => {
  it("payload ids and short literals, at most four parameters", () => {
    const asked = modelRequestProbe(
      {
        method: "GET",
        path: "/search",
        query: [
          { name: "q", payload: "marker" },
          { name: "page", literal: "2" },
        ],
      },
      held(),
    );
    expect(asked).toEqual({
      ok: true,
      probe: { method: "GET", path: "/search", query: { q: MODEL_PAYLOADS.marker, page: "2" } },
      source: "literal",
      chosen: "/search".length + "q".length + "page".length + "2".length,
    });
    const five = Array.from({ length: 5 }, (_, i) => ({ name: `p${i}`, literal: "1" }));
    expect(modelRequestProbe({ method: "GET", seed: "/", query: five }, held())).toEqual({
      ok: false,
      reason: "malformed_probe",
    });
    expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", payload: "sqlmap" }] }, held())).toEqual({
      ok: false,
      reason: "payload_unknown",
    });
    expect(
      modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", literal: "a".repeat(33) }] }, held()),
    ).toEqual({ ok: false, reason: "literal_too_long" });
    expect(
      modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "n".repeat(33), literal: "1" }] }, held()),
    ).toEqual({ ok: false, reason: "literal_too_long" });
    for (const literal of ["a b", "a&b=c", "%41", "é", "a/b", "x'y"]) {
      expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", literal }] }, held())).toEqual({
        ok: false,
        reason: "query_not_canonical",
      });
    }
    for (const name of ["a b", "", "__proto__", "constructor", "a[b]"]) {
      expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name, literal: "1" }] }, held())).toEqual({
        ok: false,
        reason: "query_not_canonical",
      });
    }
    expect(
      modelRequestProbe(
        {
          method: "GET",
          seed: "/",
          query: [
            { name: "q", literal: "1" },
            { name: "q", literal: "2" },
          ],
        },
        held(),
      ),
    ).toEqual({ ok: false, reason: "query_not_canonical" });
    expect(
      modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", literal: "1", payload: "one" }] }, held()),
    ).toEqual({ ok: false, reason: "malformed_probe" });
  });

  it("a query of the model's replaces a link's own", () => {
    expect(
      modelRequestProbe(
        { method: "GET", link: { seq: 2, n: 2 }, query: [{ name: "q", payload: "single_quote" }] },
        held(),
      ),
    ).toEqual({
      ok: true,
      probe: { method: "GET", path: "/search", query: { q: "'" } },
      source: "link",
      chosen: 1,
    });
  });

  it("Rules that do not allow queries (O-2): no query at any intensity; a link is sent without its own", () => {
    const none = held({ queries: "none" });
    expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", payload: "one" }] }, none)).toEqual({
      ok: false,
      reason: "query_not_allowed",
    });
    expect(modelRequestProbe({ method: "GET", link: { seq: 2, n: 2 } }, none)).toEqual({
      ok: true,
      probe: { method: "GET", path: "/search" },
      source: "link",
      chosen: 0,
    });
  });

  it("passive: no query even when the Rules allow them, and no literal path", () => {
    const passive = held({ intensity: "passive" });
    expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "q", payload: "one" }] }, passive)).toEqual({
      ok: false,
      reason: "query_not_allowed",
    });
    expect(modelRequestProbe({ method: "GET", path: "/api" }, passive)).toEqual({ ok: false, reason: "not_a_link" });
    expect(modelRequestProbe({ method: "GET", link: { seq: 2, n: 2 } }, passive)).toMatchObject({
      ok: true,
      probe: { method: "GET", path: "/search" },
    });
    expect(modelRequestProbe({ method: "GET", link: { seq: 2, n: 2 } }, passive)).not.toHaveProperty("probe.query");
  });
});

describe("modelRequestProbe: the state-change guard and the 256 characters", () => {
  it("refuses a literal segment or a parameter name on the word list, in any letter case", () => {
    expect(MODEL_STATE_CHANGE_WORDS).toEqual(
      expect.arrayContaining([
        "logout",
        "delete",
        "remove",
        "reset",
        "destroy",
        "pay",
        "transfer",
        "confirm",
        "unsubscribe",
      ]),
    );
    expect(modelRequestProbe({ method: "GET", path: "/account/Delete" }, held())).toEqual({
      ok: false,
      reason: "state_change_guard",
    });
    expect(modelRequestProbe({ method: "GET", path: "/logout" }, held())).toEqual({
      ok: false,
      reason: "state_change_guard",
    });
    expect(modelRequestProbe({ method: "GET", seed: "/", query: [{ name: "reset", literal: "1" }] }, held())).toEqual({
      ok: false,
      reason: "state_change_guard",
    });
    // A word list, not a control: a longer segment passes.
    expect(modelRequestProbe({ method: "GET", path: "/deleted-items" }, held())).toMatchObject({ ok: true });
  });

  it("counts the literal path, the names and the literal values: at most 256 in all", () => {
    const path = `/${["a".repeat(31), "b".repeat(31), "c".repeat(31), "d".repeat(30)].join("/")}`; // 127 characters
    const query = Array.from({ length: 4 }, (_, i) => ({ name: `${i}${"n".repeat(31)}`, literal: "v".repeat(32) }));
    expect(path).toHaveLength(127);
    expect(modelRequestProbe({ method: "GET", path, query: query.slice(0, 2) }, held())).toMatchObject({
      ok: true,
      chosen: 127 + 2 * 64,
    });
    expect(modelRequestProbe({ method: "GET", path, query: query.slice(0, 3) }, held())).toEqual({
      ok: false,
      reason: "literal_too_long",
    });
    expect(
      modelChosenChars({
        path: "/abc",
        query: [
          { name: "q", literal: "12" },
          { name: "r", payload: "marker" },
        ],
      }),
    ).toBe(4 + 1 + 2 + 1);
    expect(modelChosenChars({ seed: "/", query: "x" })).toBe(0);
  });
});

// A small deterministic generator (the repository has no property-testing library).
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
  "http:",
  "delete",
  "logout",
  " ",
  "\u0000",
  "\n",
  "é",
  "\u202e",
  "orders",
  "1001",
  "x".repeat(40),
  "admin",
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
  "robots.txt",
  "\ud800",
];
function hostileInput(random: () => number): unknown {
  const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const text = (): string =>
    Array.from({ length: Math.floor(random() * 8) }, () => pick(ATOMS)).join(random() < 0.6 ? "/" : "");
  const anything = (): unknown =>
    pick<unknown>([text(), 7, null, true, [], {}, [text()], { seq: 2, n: 1 }, { seq: text(), n: -1 }, undefined]);
  const query = (): unknown =>
    random() < 0.2
      ? anything()
      : Array.from({ length: Math.floor(random() * 6) }, () =>
          pick<unknown>([
            { name: text().slice(0, 40), literal: text() },
            {
              name: pick(["q", "id", "to", "page", "delete"]),
              payload: pick([...Object.keys(MODEL_PAYLOADS), "nope"]),
            },
            { name: "q", literal: pick(["1", "abc", "a-b_c.d~e", "x".repeat(32)]) },
            anything(),
          ]),
        );
  const input: Record<string, unknown> = { method: pick(["GET", "HEAD", "GET", "POST", "DELETE", "get", 7]) };
  const source = random();
  if (source < 0.35) input.path = random() < 0.5 ? `/${text()}` : text();
  else if (source < 0.55) input.seed = pick([...MODEL_SEEDS, "/x", 7]);
  else if (source < 0.8)
    input.link = pick<unknown>([{ seq: 2, n: 1 }, { seq: 2, n: 2 }, { seq: 2, n: 99 }, { seq: -1, n: 1 }, anything()]);
  else if (source < 0.9) Object.assign(input, { path: `/${text()}`, seed: "/" });
  if (random() < 0.5) input.query = query();
  if (random() < 0.1) input[pick(["headers", "body", "host", "url", "cookie", "scheme", "port"])] = anything();
  return random() < 0.03 ? anything() : input;
}

describe("modelRequestProbe (property): whatever the input, nothing or a canonical bounded probe", () => {
  it("20,000 hostile inputs at each intensity and Rules setting", () => {
    const random = prng(0x15b);
    let passed = 0;
    for (let i = 0; i < 20_000; i++) {
      const intensity = i % 2 === 0 ? ("safe-active" as const) : ("passive" as const);
      const queries = i % 4 < 2 ? ("allowed" as const) : ("none" as const);
      const input = hostileInput(random);
      const result = modelRequestProbe(input, held({ intensity, queries }));
      if (!result.ok) {
        expect(CAMPAIGN_REFUSAL_REASONS).toContain(result.reason);
        continue;
      }
      passed += 1;
      const { probe } = result;
      expect(["GET", "HEAD"]).toContain(probe.method);
      // Canonical: the 15a rule accepts it, so what is authorised is what is sent.
      const target = campaignRequestTarget(probe);
      expect(target).not.toBeNull();
      expect(target).toMatch(/^\/(?!\/)[A-Za-z0-9\-._~/]*(\?[A-Za-z0-9\-._~%=&]*)?$/);
      // No authority, scheme or port can be named: the path is all there is.
      expect(probe.path.startsWith("/")).toBe(true);
      expect(probe.path).not.toContain("//");
      expect(Object.keys(probe).sort()).toEqual(
        probe.query === undefined ? ["method", "path"] : ["method", "path", "query"],
      );
      expect(result.chosen).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.chosenCharsMax);
      expect(result.chosen).toBe(modelChosenChars(input));
      if (queries === "none" || intensity === "passive") expect(probe.query).toBeUndefined();
      if (intensity === "passive") expect(result.source).not.toBe("literal");
      if (probe.query !== undefined) {
        expect(Object.keys(probe.query).length).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.queryParamsMax);
        for (const value of Object.values(probe.query)) {
          expect(
            (Object.values(MODEL_PAYLOADS) as string[]).includes(value) || /^[A-Za-z0-9\-._~]{0,32}$/.test(value),
          ).toBe(true);
        }
      }
    }
    // Not vacuous: the generator does produce probes that pass.
    expect(passed).toBeGreaterThan(500);
  });
});
