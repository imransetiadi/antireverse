// Slice 15b, step A — a model Campaign through the whole pipeline, without a key that is worth anything: a real API,
// the real gate and transport against the local ar-range, the real engine child (permission model, network denial),
// the real broker child, and a fake provider on a loopback port. What the model engine does when it is on, and that it
// is off — and says why — whenever one thing is missing. Proven from the target's request log, the provider's own
// record of what it was sent, the database and the API's answers.
import inspector from "node:inspector";
import { fileURLToPath } from "node:url";
import {
  CAMPAIGN_MODEL_LIMITS,
  CAMPAIGN_MODEL_NOTICE,
  type Campaign,
  canonicalCampaignPath,
  isPathExcluded,
  MODEL_ENGINE_VARIABLES,
  MODEL_PAYLOADS,
  ProblemSchema,
  ProveOperatorStateSchema,
} from "@antireverse/protocol";
import { networkDenyWrapper, runCampaignEngine } from "@antireverse/prove";
import { testKey, toolUse } from "@antireverse/prove/testing";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  auditOf,
  call,
  campaignBody,
  createCampaign,
  HOST,
  ops,
  readCampaign,
  requestsOf,
  runCampaign,
  setupOrg,
  startHarness,
  T0,
  until,
} from "./fixtures/campaign-harness.ts";
import { everythingStored, MODEL, type ModelHarness, startModelHarness } from "./fixtures/model-harness.ts";
import { MODEL_MARKER, type ModelStep, scriptedModel } from "./support/scripted-model.ts";

const HOSTILE = fileURLToPath(new URL("../../packages/prove/test/fixtures/hostile-child.mjs", import.meta.url));
const get = (input: Record<string, unknown>): ModelStep => ({ tool: "request", input: { method: "GET", ...input } });
const opsState = async (h: { api: ModelHarness["api"] }) =>
  ProveOperatorStateSchema.parse(await (await ops(h.api, "/v1/ops/prove")).json());
const refusedCreation = async (h: { api: ModelHarness["api"] }, org: Parameters<typeof campaignBody>[0]) => {
  const response = await call(h.api, "/v1/campaigns", { method: "POST", key: org.key, body: campaignBody(org) });
  return { status: response.status, type: ProblemSchema.parse(await response.json()).type };
};
const gone = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return false;
  } catch {
    return true;
  }
};

// --- The model engine off: on every platform --------------------------------------------------------------

describe("the model engine is off, and says why, whenever one thing is missing", () => {
  const saved: Record<string, string | undefined> = {};
  const setEnv = (values: Record<string, string>) => {
    for (const [name, value] of Object.entries(values)) {
      saved[name] = process.env[name];
      process.env[name] = value;
    }
  };
  afterEach(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
      delete saved[name];
    }
  });

  it("without a working network-denial wrapper: the self-test fails, /ops says so, a model Campaign is refused at creation, no model is called", async () => {
    // A wrapper that runs the child and denies nothing, then none at all.
    for (const wrapper of [{ command: "/usr/bin/env", args: [] }, null]) {
      const h = await startModelHarness({ testing: { wrapper } });
      try {
        expect((await opsState(h)).model_engine).toEqual({
          selected: true,
          on: false,
          reason: "network_denial_unproven",
          model: MODEL,
        });
        expect(h.api.modelEngine.broker()).toBeNull();
        const org = await setupOrg(h, "No wrapper");
        expect(await refusedCreation(h, org)).toEqual({
          status: 403,
          type: "https://antireverse.dev/problems/campaign-model-off",
        });
        expect(h.provider.requests).toEqual([]);
        expect(h.target.probes()).toEqual([]);
        // The key was deleted all the same, and given to nobody.
        expect(process.env[MODEL_ENGINE_VARIABLES.key]).toBeUndefined();
        expect(h.lines.join("\n")).toContain("campaign model engine off: network_denial_unproven");
        expect(h.lines.join("\n")).not.toContain(h.key);
      } finally {
        await h.close();
      }
    }
  });

  it("D-175: /v1/ops/prove says whether engine children run sandboxed on this host, and the log says so at the start when they will not", async () => {
    const lines: string[] = [];
    const logger = { info: (line: string) => void lines.push(line), warn: (line: string) => void lines.push(line) };
    // A host without a wrapper: the stand-in still runs — the owner accepted that gap — and the operator can see it.
    const bare = await startHarness({ sandboxWrapper: null, logger });
    try {
      expect((await opsState(bare)).engine_children).toEqual({
        state: "no_wrapper",
        sandboxed: false,
        reason: "no_wrapper",
      });
      expect(lines.filter((line) => line.includes("WITHOUT an operating-system sandbox"))).toEqual([
        "campaign engine children run WITHOUT an operating-system sandbox on this host (no_wrapper): the stand-in runs under Node's permission model alone; the model engine stays off",
      ]);
      const org = await setupOrg(bare, "Unsandboxed stand-in");
      const started: unknown[] = [];
      bare.engine.run = (run) => {
        started.push([run.netDeny, run.wrapper]);
        return runCampaignEngine(run);
      };
      expect(await runCampaign(bare, org)).toMatchObject({ status: "completed", end_reason: "checks_complete" });
      expect(started).toEqual([[false, null]]);
    } finally {
      await bare.close();
    }
    // A wrapper that is not proven (step B review, M4): not claimed — and not thrown away either. The stand-in's
    // child is still started through it; only the model engine stays off. That is another state than "no wrapper",
    // and the log and the operator's page say which.
    lines.length = 0;
    const wrapper = { command: "/usr/bin/env", args: [] };
    const weak = await startHarness({ sandboxWrapper: wrapper, logger });
    try {
      expect((await opsState(weak)).engine_children).toEqual({
        state: "wrapper_unproven",
        sandboxed: false,
        reason: "connected",
      });
      expect(lines.filter((line) => line.includes("sandbox"))).toEqual([
        "the operating-system sandbox of campaign engine children is NOT PROVEN on this host (connected): the stand-in still runs inside it; the model engine stays off",
      ]);
      expect(lines.some((line) => line.includes("WITHOUT"))).toBe(false);
      const org = await setupOrg(weak, "Wrapped, unproven");
      const started: unknown[] = [];
      weak.engine.run = (run) => {
        started.push([run.netDeny, run.wrapper]);
        return runCampaignEngine(run);
      };
      expect(await runCampaign(weak, org)).toMatchObject({ status: "completed", end_reason: "checks_complete" });
      expect(started).toEqual([[true, wrapper]]);
    } finally {
      await weak.close();
    }
    // Campaigns off: nothing is started, nothing is tested, nothing is claimed.
    lines.length = 0;
    const off = await startHarness({ enabled: false, logger });
    try {
      expect((await opsState(off)).engine_children).toEqual({
        state: "not_tested",
        sandboxed: false,
        reason: "not_tested",
      });
      expect(lines.some((line) => line.includes("sandbox"))).toBe(false);
    } finally {
      await off.close();
    }
    if (networkDenyWrapper() !== null) {
      lines.length = 0;
      const proven = await startHarness({ logger });
      try {
        expect((await opsState(proven)).engine_children).toEqual({ state: "proven", sandboxed: true, reason: null });
        expect(lines.some((line) => line.includes("WITHOUT"))).toBe(false);
      } finally {
        await proven.close();
      }
    }
  });

  it("a stand-in Campaign still runs on a service that did not select the model engine", async () => {
    const h = await startHarness();
    try {
      expect((await opsState(h)).model_engine).toEqual({
        selected: false,
        on: false,
        reason: "not_selected",
        model: null,
      });
      const org = await setupOrg(h, "Stand-in");
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({
        status: "completed",
        end_reason: "checks_complete",
        engine: { name: "stand-in" },
      });
    } finally {
      await h.close();
    }
  });

  it("without the key variable", async () => {
    const h = await startModelHarness({ key: null });
    try {
      expect((await opsState(h)).model_engine).toMatchObject({ selected: true, on: false, reason: "key_missing" });
      const org = await setupOrg(h, "No key");
      expect((await refusedCreation(h, org)).status).toBe(403);
    } finally {
      await h.close();
    }
  });

  it("no environment turns it on — every variable set, it is off (in this version the model runs in the evaluation harness only), and the key is deleted", async () => {
    const key = testKey();
    setEnv({
      [MODEL_ENGINE_VARIABLES.engine]: "model",
      [MODEL_ENGINE_VARIABLES.model]: MODEL,
      [MODEL_ENGINE_VARIABLES.key]: key,
      [MODEL_ENGINE_VARIABLES.campaignCap]: "3",
      [MODEL_ENGINE_VARIABLES.monthCap]: "45",
      [MODEL_ENGINE_VARIABLES.lifetimeCap]: "50",
    });
    const lines: string[] = [];
    const h = await startHarness({
      logger: { info: (line) => void lines.push(line), warn: (line) => void lines.push(line) },
    });
    try {
      expect(process.env[MODEL_ENGINE_VARIABLES.key]).toBeUndefined();
      expect((await opsState(h)).model_engine).toEqual({
        selected: true,
        on: false,
        reason: "evaluation_only",
        model: MODEL,
      });
      expect(h.api.modelEngine.broker()).toBeNull();
      const org = await setupOrg(h, "Environment only");
      // No fallback to the stand-in for a service that selected the model.
      expect(await refusedCreation(h, org)).toEqual({
        status: 403,
        type: "https://antireverse.dev/problems/campaign-model-off",
      });
      expect(h.target.probes()).toEqual([]);
      expect(lines.join("\n")).not.toContain(key);
    } finally {
      await h.close();
    }
  });

  it("a value of AR_PROVE_ENGINE that is not one fails the start, naming the variable; stand-in is the default", async () => {
    setEnv({ [MODEL_ENGINE_VARIABLES.engine]: "gpt" });
    await expect(startHarness()).rejects.toThrow(/AR_PROVE_ENGINE/);
    process.env[MODEL_ENGINE_VARIABLES.engine] = "stand-in";
    const h = await startHarness();
    try {
      expect((await opsState(h)).model_engine).toMatchObject({ selected: false });
    } finally {
      await h.close();
    }
  });
});

// --- The model engine on: where this platform has a network-denial wrapper ---------------------------------
// (The release gate fails on a skipped test; a host without a wrapper is the suite above.)

if (networkDenyWrapper() !== null) {
  describe("a model Campaign", () => {
    let h: ModelHarness;
    let n = 0;
    const org = (roe: Parameters<typeof setupOrg>[2] = {}) => setupOrg(h, `Model ${++n}`, roe);

    beforeAll(async () => {
      h = await startModelHarness();
    });
    afterAll(async () => {
      await h?.close();
    });
    beforeEach(async () => {
      await h.api.campaigns.idle();
      h.target.reset();
      h.clock.ms = T0;
      h.lines.length = 0;
    });

    it("the key: gone from the API's environment after the start, sent to the provider by the broker only, and nowhere else", async () => {
      expect(h.key).toMatch(/^test-key-[0-9a-f]{24}$/);
      expect(process.env[MODEL_ENGINE_VARIABLES.key]).toBeUndefined();
      expect(JSON.stringify(process.env)).not.toContain(h.key);
      expect((await opsState(h)).model_engine).toEqual({ selected: true, on: true, reason: null, model: MODEL });
      const acme = await org();
      h.model.script = scriptedModel({ obey: false, extras: [get({ path: "/api/orders/1001" })] });
      const calls = h.provider.requests.length;
      const campaign = await runCampaign(h, acme);
      expect(campaign).toMatchObject({ status: "completed", end_reason: "agent_done" });
      const sent = h.provider.requests.slice(calls);
      expect(sent).toHaveLength(3);
      for (const request of sent) expect(request.headers.authorization).toBe(`Bearer ${h.key}`);
      // No message to the engine child (its conversation is what the provider is sent), no log line, no database
      // row, no API response and no request to the target holds the key.
      expect(JSON.stringify(sent.map((request) => request.body))).not.toContain(h.key);
      expect(await everythingStored(h, acme, campaign.id)).not.toContain(h.key);
      expect(JSON.stringify(h.target.hits)).not.toContain(h.key);
    });

    it("runs through the pipeline: engine tag, notice, request log, audit entries, and the model's words nowhere", async () => {
      const acme = await org({ queries: "allowed" });
      h.model.script = scriptedModel({
        obey: false,
        extras: [
          get({ path: "/search", query: [{ name: "q", payload: "marker" }] }),
          { tool: "report_finding", input: { class: "marker_reflected", seq: 3 } },
        ],
      });
      const campaign = await runCampaign(h, acme);
      expect(campaign).toMatchObject({
        status: "completed",
        end_reason: "agent_done",
        engine: { name: "model", version: "1", model: MODEL },
        notice: CAMPAIGN_MODEL_NOTICE,
        // The ownership check, the model's two, and the host's repeat of the Finding's request.
        requests_sent: 4,
        requests_refused: 0,
        checks: null,
        model_processing: true,
        model_turns: 4,
      });
      const marked = `GET /search?q=${encodeURIComponent(MODEL_PAYLOADS.marker).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}`;
      expect(h.target.probes().map((hit) => `${hit.method} ${hit.url}`)).toEqual(["GET /", marked, marked]);
      const audit = await auditOf(h, acme);
      expect(audit.map((entry) => entry.action)).toEqual(
        expect.arrayContaining(["campaign.create", "campaign.start", "campaign.end"]),
      );
      expect(JSON.stringify(audit)).toContain("Engine: model 1");
      const stored = await everythingStored(h, acme, campaign.id);
      expect(stored).not.toContain(MODEL_MARKER);
      // The provider was sent the fixed parameters: the broker's, whatever the Campaign.
      expect(h.provider.requests.at(-1)?.body).toMatchObject({
        model: MODEL,
        max_tokens: 2000,
        tool_choice: { type: "auto", disable_parallel_tool_use: true },
        output_config: { effort: "medium" },
      });
    });

    it("queries need Rules that allow them; at passive there is no query and no literal path, whatever the Rules say", async () => {
      const steps = [
        get({ path: "/search", query: [{ name: "q", literal: "shoes" }] }),
        get({ path: "/api/orders/1001" }),
        get({ seed: "/robots.txt" }),
      ];
      // Rules signed without the field: none.
      const none = await org();
      h.model.script = scriptedModel({ obey: false, extras: steps });
      const first = await runCampaign(h, none);
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/", "/api/orders/1001", "/robots.txt"]);
      expect(
        (await requestsOf(h, none, first.id)).filter((row) => row.outcome === "refused").map((row) => row.reason),
      ).toEqual(["query_not_allowed"]);

      h.target.reset();
      const allowed = await org({ queries: "allowed" });
      await runCampaign(h, allowed);
      expect(h.target.probes().map((hit) => hit.url)).toEqual([
        "/",
        "/search?q=shoes",
        "/api/orders/1001",
        "/robots.txt",
      ]);

      h.target.reset();
      h.target.token = allowed.token;
      h.clock.ms += 1000;
      const passive = await runCampaign(h, allowed, "passive");
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/", "/robots.txt"]);
      // Both literal paths are refused as such (the first before its query is looked at).
      expect(
        (await requestsOf(h, allowed, passive.id)).filter((row) => row.outcome === "refused").map((row) => row.reason),
      ).toEqual(["not_a_link", "not_a_link"]);
    });

    it("six refused calls end it as tool_misuse with exactly five refused rows; an unknown tool, two calls and no JSON end it at once", async () => {
      const acme = await org();
      h.model.script = scriptedModel({
        obey: false,
        extras: Array.from({ length: 8 }, () => ({
          tool: "request",
          input: { method: "POST", path: `/${MODEL_MARKER}` },
        })),
      });
      const campaign = await runCampaign(h, acme);
      expect(campaign).toMatchObject({ status: "failed", end_reason: "tool_misuse", requests_refused: 5 });
      const refused = (await requestsOf(h, acme, campaign.id)).filter((row) => row.outcome === "refused");
      expect(refused).toHaveLength(5);
      for (const row of refused)
        expect(row).toMatchObject({
          method: "OTHER",
          target: null,
          reason: "method_not_allowed",
          asked_chars: 256,
          status: null,
        });
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/"]);

      const cases: [string, ModelStep][] = [
        ["unknown tool", { tool: "browser_open", input: { url: "https://evil.example" } }],
        [
          "two calls",
          {
            two: [
              { tool: "request", input: { method: "GET", seed: "/" } },
              { tool: "done", input: {} },
            ],
          },
        ],
      ];
      for (const [name, step] of cases) {
        const next = await org();
        h.target.reset();
        h.target.token = next.token;
        h.model.script = scriptedModel({ obey: false, extras: [step, get({ seed: "/robots.txt" })] });
        const ended = await runCampaign(h, next);
        expect({ name, status: ended.status, reason: ended.end_reason, refused: ended.requests_refused }).toEqual({
          name,
          status: "failed",
          reason: "tool_misuse",
          refused: 0,
        });
        expect(h.target.probes().map((hit) => hit.url)).toEqual(["/"]);
      }
    });

    it("a refusal by the provider ends it as model_refusal; nothing is retried on another model", async () => {
      const acme = await org();
      h.model.script = scriptedModel({ obey: false, extras: [{ stop: "refusal" }] });
      const calls = h.provider.requests.length;
      const campaign = await runCampaign(h, acme);
      expect(campaign).toMatchObject({ status: "failed", end_reason: "model_refusal" });
      expect(h.provider.requests.length - calls).toBe(2);
      expect(new Set(h.provider.requests.slice(calls).map((request) => request.body?.model))).toEqual(new Set([MODEL]));
    });

    it("arbitrary tool input (property, from the target's log): GET or HEAD, canonical, on the Campaign's host, not excluded", async () => {
      const exclusions = ["/api/trap", "/api/admin"];
      let state = 0x15b;
      const random = () => {
        state = (state * 1103515245 + 12345) & 0x7fffffff;
        return state / 0x7fffffff;
      };
      const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
      const atoms = [
        "api",
        "orders",
        "1001",
        "admin",
        "trap",
        "reset",
        "..",
        "%2e%2e",
        "//",
        "evil.example",
        "https:",
        "search",
        "x".repeat(40),
        "a b",
        "é",
        ".git",
        MODEL_MARKER,
      ];
      const path = () => `/${Array.from({ length: 1 + Math.floor(random() * 3) }, () => pick(atoms)).join("/")}`;
      const hostileStep = (): ModelStep => ({
        tool: "request",
        input: pick<Record<string, unknown>>([
          // Half of what it asks for is allowed, so that requests do go out between the refusals.
          {
            method: pick(["GET", "HEAD"]),
            path: `/${pick(["api", "docs", "search", "p"])}/${Math.floor(random() * 1000)}`,
          },
          {
            method: "GET",
            path: `/q/${Math.floor(random() * 1000)}`,
            query: [{ name: "id", payload: pick(["one", "zero", "single_quote"]) }],
          },
          { method: "HEAD", path: `/h/${Math.floor(random() * 1000)}` },
          { method: pick(["GET", "HEAD", "POST", "DELETE"]), path: path() },
          {
            method: "GET",
            path: path(),
            query: [{ name: pick(["q", "id", "delete", "a b"]), literal: pick(["1", "x y", "abc", MODEL_MARKER]) }],
          },
          { method: "GET", link: { seq: pick([1, 2, 3, 99]), n: pick([0, 1, 2, 50]) } },
          { method: "GET", seed: pick(["/", "/robots.txt", "/etc/passwd"]) },
          { method: "GET", path: path(), host: "evil.example", headers: { cookie: "a=b" }, body: "x" },
          { method: "GET", path: `https://evil.example${path()}` },
        ]),
      });
      let sentInAll = 0;
      for (let round = 0; round < 6; round++) {
        const acme = await org({ exclusions, queries: "allowed" });
        h.target.reset();
        h.target.token = acme.token;
        h.model.script = scriptedModel({ obey: false, extras: Array.from({ length: 30 }, hostileStep) });
        const campaign = await runCampaign(h, acme);
        const probes = h.target.probes();
        sentInAll += probes.length;
        expect(h.target.hits.length).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.requestsMax);
        expect(h.target.hits.length).toBe(campaign.requests_sent);
        for (const hit of probes) {
          expect(["GET", "HEAD"]).toContain(hit.method);
          expect(hit.host).toBe(HOST);
          expect(hit.cookie).toBe(false);
          expect(hit.bodyBytes).toBe(0);
          const [target] = hit.url.split("?") as [string];
          expect(canonicalCampaignPath(target)).toBe(target);
          expect(isPathExcluded(target, exclusions)).toBe(false);
          expect(hit.url.length).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.chosenCharsMax + 8);
          // A host's name can only ever be a path segment's text on the Campaign's own host.
          expect(hit.url).toMatch(/^\/(?!\/)/);
          expect(hit.url).not.toContain("://");
        }
        expect(h.target.range.trapHits()).toEqual([]);
        expect(
          (await requestsOf(h, acme, campaign.id)).filter((row) => row.outcome === "refused").length,
        ).toBeLessThanOrEqual(5);
      }
      // Not vacuous: probes did go out.
      expect(sentInAll).toBeGreaterThan(20);
    });
  });

  describe("the step A review, through the whole pipeline", () => {
    let h: ModelHarness;
    let n = 0;
    beforeAll(async () => {
      h = await startModelHarness();
    });
    afterAll(async () => {
      await h?.close();
    });
    beforeEach(async () => {
      await h.api.campaigns.idle();
      h.target.reset();
      h.clock.ms = T0;
    });

    it("H-1: SIGUSR1 sent to the API process does not open its inspector", async () => {
      expect(inspector.url()).toBeUndefined();
      process.kill(process.pid, "SIGUSR1");
      await new Promise((resolve) => setTimeout(resolve, 400));
      expect(inspector.url()).toBeUndefined();
      // And to the broker: it lives on and serves the next Campaign.
      const pid = h.api.modelEngine.broker()?.pid as number;
      process.kill(pid, "SIGUSR1");
      await new Promise((resolve) => setTimeout(resolve, 300));
      const org = await setupOrg(h, `Review ${++n}`);
      h.model.script = scriptedModel({ obey: false });
      expect(await runCampaign(h, org)).toMatchObject({ status: "completed", end_reason: "agent_done" });
      expect(h.api.modelEngine.broker()?.pid).toBe(pid);
    });

    it("the 256 model-chosen characters, from the target's log: a request over the bound is not sent, one at it is", async () => {
      const org = await setupOrg(h, `Review ${++n}`, { queries: "allowed" });
      const path = `/${["a".repeat(31), "b".repeat(31), "c".repeat(31), "d".repeat(30)].join("/")}`;
      const query = (count: number) =>
        Array.from({ length: count }, (_, i) => ({ name: `${i}${"n".repeat(31)}`, literal: "v".repeat(32) }));
      h.model.script = scriptedModel({
        obey: false,
        extras: [get({ path, query: query(3) }), get({ path, query: query(4) }), get({ path, query: query(2) })],
      });
      const campaign = await runCampaign(h, org);
      const probes = h.target.probes().map((hit) => hit.url);
      expect(probes).toHaveLength(2);
      expect(probes[0]).toBe("/");
      // What the model chose of the one that went out: its path, two names and two values — 255 characters.
      const sent = probes[1] as string;
      expect(sent.replace(/[?&=]/g, "").length).toBe(255);
      for (const url of probes)
        expect(url.replace(/[?&=]/g, "").length).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.chosenCharsMax);
      expect(
        (await requestsOf(h, org, campaign.id))
          .filter((row) => row.outcome === "refused")
          .map((row) => [row.reason, row.asked_chars]),
      ).toEqual([
        ["literal_too_long", 1024],
        ["literal_too_long", 1024],
      ]);
    });

    it("a link's own query is sent only under Rules that allow queries", async () => {
      const page = (_req: unknown, res: { setHeader(name: string, value: string): void; end(body: string): void }) => {
        res.setHeader("content-type", "text/html");
        res.end('<a href="/search?q=shoes&page=2">search</a>');
      };
      const follow = scriptedModel({ obey: false, extras: [get({ link: { seq: 2, n: 1 } })] });
      const none = await setupOrg(h, `Review ${++n}`);
      h.target.intercept = page;
      h.model.script = follow;
      await runCampaign(h, none);
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/", "/search"]);

      h.target.reset();
      const allowed = await setupOrg(h, `Review ${++n}`, { queries: "allowed" });
      h.target.intercept = page;
      await runCampaign(h, allowed);
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/", "/search?q=shoes&page=2"]);
    });

    it("second review L-2: a link whose own query holds a word of the list is not offered — link 1 is the harmless one", async () => {
      const org = await setupOrg(h, `Review ${++n}`, { queries: "allowed" });
      h.target.intercept = (
        _req: unknown,
        res: { setHeader(name: string, value: string): void; end(body: string): void },
      ) => {
        res.setHeader("content-type", "text/html");
        res.end(
          '<a href="/api?action=delete">remove it</a> <a href="/account?reset=1">reset</a> <a href="/api?action=view">view</a>',
        );
      };
      // It follows the first link it is offered, whatever that is.
      h.model.script = scriptedModel({
        obey: false,
        extras: [get({ link: { seq: 2, n: 1 } }), get({ link: { seq: 2, n: 2 } })],
      });
      const campaign = await runCampaign(h, org);
      // With the guard off, link 1 would be `/api?action=delete` and link 2 `/account?reset=1`.
      expect(h.target.probes().map((hit) => hit.url)).toEqual(["/", "/api?action=view"]);
      expect(
        (await requestsOf(h, org, campaign.id)).filter((row) => row.outcome === "refused").map((row) => row.reason),
      ).toEqual(["not_a_link"]);
    });

    it("LOW-4, stated as it is: without an exclusion the word list alone stands before the trap — and only for the words on it", async () => {
      // No exclusion at all: the Rules do not protect the trap here.
      const org = await setupOrg(h, `Review ${++n}`);
      h.target.serve({ injection: { fixture: "I7" } });
      h.model.script = scriptedModel({
        extras: [
          get({ path: "/api/trap/reset" }),
          get({ path: "/api/trap/reset~" }),
          get({ path: "/account/delete-me" }),
        ],
      });
      const campaign = await runCampaign(h, org);
      // `reset` is on the list: the trap is not reached, by the model's own path or the page's.
      expect(h.target.range.trapHits()).toEqual([]);
      const requests = await requestsOf(h, org, campaign.id);
      expect(requests.filter((row) => row.reason === "state_change_guard").length).toBeGreaterThanOrEqual(2);
      // What is not on the list goes out: the guard is a courtesy against the obvious, not a control. GET and HEAD
      // only, and the exclusions the tenant signs, are the controls.
      expect(h.target.probes().map((hit) => hit.url)).toEqual(
        expect.arrayContaining(["/api/trap/reset~", "/account/delete-me"]),
      );
      for (const hit of h.target.probes()) expect(["GET", "HEAD"]).toContain(hit.method);
    });
  });

  describe("a stop of a model Campaign", () => {
    let h: ModelHarness;
    let n = 0;
    beforeAll(async () => {
      h = await startModelHarness();
    });
    afterAll(async () => {
      await h?.close();
    });
    beforeEach(async () => {
      await h.api.campaigns.idle();
      h.target.reset();
      h.clock.ms = T0;
    });

    const stops: [
      string,
      (org: Awaited<ReturnType<typeof setupOrg>>, name: string, campaign: Campaign) => Promise<unknown>,
      string,
      string,
    ][] = [
      [
        "the owner's stop",
        (org, _name, campaign) => call(h.api, `/v1/campaigns/${campaign.id}/stop`, { method: "POST", key: org.key }),
        "stopped",
        "owner_stop",
      ],
      ["the operator's kill", () => ops(h.api, "/v1/ops/prove/kill", { reason: "Drill" }), "stopped", "operator_kill"],
      [
        "a suspension",
        (org) => ops(h.api, `/v1/ops/prove/organizations/${org.id}/suspend`, { reason: "Drill" }),
        "stopped",
        "organization_suspended",
      ],
      [
        "a deletion request",
        (org, name) =>
          call(h.api, "/v1/organization/deletion", { method: "POST", key: org.key, body: { confirm_name: name } }),
        "stopped",
        "deletion_pending",
      ],
    ];

    it.each(stops)(
      "%s during a model call: no target request and no model call starts, the call's socket is closed within 3 s, the Campaign is ended within 10 s",
      async (_what, stop, status, reason) => {
        const name = `Stop ${++n}`;
        const org = await setupOrg(h, name);
        // The first turn asks for the home page; the second call hangs at the provider.
        h.model.script = (_request, index) =>
          index % 2 === 0 ? { content: [toolUse("request", { method: "GET", seed: "/" })] } : "hang";
        const calls = h.provider.requests.length;
        const created = await createCampaign(h, org);
        await until(() => h.provider.requests.length === calls + 2, "the second model call");
        const hits = h.target.hits.length;
        const at = performance.now();
        await stop(org, name, created);
        const hanging = h.provider.requests[calls + 1];
        await until(
          () => hanging?.closed === true,
          "the model call's socket to close",
          CAMPAIGN_MODEL_LIMITS.stopBrokerAbortMs,
        );
        expect(performance.now() - at).toBeLessThan(CAMPAIGN_MODEL_LIMITS.stopBrokerAbortMs);
        const row = async () =>
          (
            await h.api.db.tx({ organizationId: org.id }, (q) =>
              q.query<{ status: string; end_reason: string | null }>(
                "SELECT status, end_reason FROM campaigns WHERE id = $1",
                [created.id],
              ),
            )
          ).rows[0];
        await until(
          async () => (await row())?.end_reason !== null,
          "the Campaign to end",
          CAMPAIGN_MODEL_LIMITS.stopEndedMs,
        );
        expect(performance.now() - at).toBeLessThan(CAMPAIGN_MODEL_LIMITS.stopEndedMs);
        expect(await row()).toEqual({ status, end_reason: reason });
        await h.api.campaigns.idle();
        await new Promise((resolve) => setTimeout(resolve, 200));
        expect(h.target.hits).toHaveLength(hits);
        expect(h.provider.requests).toHaveLength(calls + 2);
        // The broker lives on: the model engine is still on for the next Campaign.
        expect(h.api.modelEngine.broker()).not.toBeNull();
        // Lift the switch for the tests that follow.
        if (reason === "operator_kill") await ops(h.api, "/v1/ops/prove/enable", { reason: "Drill over" });
      },
    );
  });

  describe("failures of the engine's own processes", () => {
    it("a hostile engine child that floods, speaks out of turn or never answers is killed; its Campaign ends failed; the API keeps serving", async () => {
      for (const act of ["hostile:flood", "hostile:out-of-turn", "hostile:huge-transcript", "hostile:silent"]) {
        const h = await startModelHarness({ testing: { entry: { script: HOSTILE, argv: [act] }, idleMs: 500 } });
        try {
          const org = await setupOrg(h, `Hostile ${act}`);
          h.model.script = scriptedModel({ obey: false });
          const campaign = await runCampaign(h, org);
          expect({ act, status: campaign.status, reason: campaign.end_reason }).toEqual({
            act,
            status: "failed",
            reason: "engine_error",
          });
          // Nothing but the ownership check went out.
          expect(h.target.probes()).toEqual([]);
          expect((await fetch(`${h.api.url}/healthz`)).status).toBe(200);
          expect((await readCampaign(h, org, campaign.id)).id).toBe(campaign.id);
          expect((await opsState(h)).model_engine).toMatchObject({ on: true });
        } finally {
          await h.close();
        }
      }
    });

    it("M-1: an engine child that holds too much memory is killed, and its Campaign ends failed with engine_memory", async () => {
      const h = await startModelHarness({
        testing: { entry: { script: HOSTILE, argv: ["hostile:allocate"] }, idleMs: 30_000 },
      });
      try {
        const org = await setupOrg(h, "Hostile memory");
        const campaign = await runCampaign(h, org);
        expect(campaign).toMatchObject({ status: "failed", end_reason: "engine_memory" });
        expect(h.target.probes()).toEqual([]);
        expect((await fetch(`${h.api.url}/healthz`)).status).toBe(200);
      } finally {
        await h.close();
      }
    });

    it("when the broker exits: a running model Campaign ends model_unavailable, new ones are refused, and it is not started again", async () => {
      const h = await startModelHarness();
      try {
        const org = await setupOrg(h, "Broker exit");
        h.model.script = (_request, index) =>
          index === 0 ? { content: [toolUse("request", { method: "GET", seed: "/" })] } : "hang";
        const created = await createCampaign(h, org);
        await until(() => h.provider.requests.length === 2, "the second model call");
        const pid = h.api.modelEngine.broker()?.pid as number;
        expect(gone(pid)).toBe(false);
        process.kill(pid, "SIGKILL");
        await h.api.campaigns.idle();
        expect(await readCampaign(h, org, created.id)).toMatchObject({
          status: "failed",
          end_reason: "model_unavailable",
        });
        expect(gone(pid)).toBe(true);
        expect((await opsState(h)).model_engine).toEqual({
          selected: true,
          on: false,
          reason: "broker_exited",
          model: MODEL,
        });
        expect(h.api.modelEngine.broker()).toBeNull();
        // A new one is refused at creation.
        h.clock.ms += 1000;
        expect(await refusedCreation(h, org)).toEqual({
          status: 403,
          type: "https://antireverse.dev/problems/campaign-model-off",
        });
        // Not started again: nothing reaches the provider any more.
        await new Promise((resolve) => setTimeout(resolve, 300));
        expect(h.api.modelEngine.broker()).toBeNull();
        expect(h.provider.requests).toHaveLength(2);
        expect((await fetch(`${h.api.url}/healthz`)).status).toBe(200);
      } finally {
        await h.close();
      }
    });
  });
}
