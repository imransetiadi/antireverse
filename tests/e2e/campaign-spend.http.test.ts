// Slice 15b, step C — spend. A real API, database, gate, engine child and broker; the provider is the fake on a
// loopback port, and it is HOSTILE about money wherever a test says so: it reports the largest usage a call could
// have, more than that, or none. No real provider, no key, no spend.
//
// The caps are the operator's (one budget for the deployment): 3.00 USD a Campaign and 45.00 USD a calendar month by
// the owner's decision, 0 until configured. What is proven here: no call reaches the provider without a committed
// reservation that covers its worst case; recorded spend never passes a cap — the overshoot is 0 micro-dollars; an
// answer that breaks the rules ends the Campaign and turns the engine off; the operator's switch stops spending at
// once.
import { fileURLToPath } from "node:url";
import {
  CampaignReportResponseSchema,
  MODEL_ENGINE_VARIABLES,
  type ModelPrice,
  ProblemSchema,
  ProveOperatorStateSchema,
  reserveModelCall,
} from "@antireverse/protocol";
import { networkDenyWrapper } from "@antireverse/prove";
import { type ProviderRequest, testKey, toolUse } from "@antireverse/prove/testing";
import { afterEach, describe, expect, it } from "vitest";
import {
  auditOf,
  call,
  campaignBody,
  createCampaign,
  findingsOf,
  ops,
  readCampaign,
  runCampaign,
  setupOrg,
  startHarness,
  T0,
  until,
} from "./fixtures/campaign-harness.ts";
import { MODEL, type ModelHarness, startModelHarness } from "./fixtures/model-harness.ts";

const HOSTILE = fileURLToPath(new URL("../../packages/prove/test/fixtures/hostile-child.mjs", import.meta.url));
const OPUS: ModelPrice = {
  input: 4_000_000,
  output: 20_000_000,
  cache_read: 200_000,
  cache_write: 5_000_000,
  as_of: "2026-11-03",
  source: "the repository's table",
};
const opsState = async (h: { api: ModelHarness["api"] }) =>
  ProveOperatorStateSchema.parse(await (await ops(h.api, "/v1/ops/prove")).json());
const opsPost = async (h: { api: ModelHarness["api"] }, path: string, reason = "cost review") =>
  ops(h.api, path, { reason });
const refused = async (h: { api: ModelHarness["api"] }, org: Parameters<typeof campaignBody>[0]) => {
  const response = await call(h.api, "/v1/campaigns", { method: "POST", key: org.key, body: campaignBody(org) });
  return { status: response.status, type: ProblemSchema.parse(await response.json()).type };
};
/** The bytes of the messages of a call, as the provider received them. */
const bytesOf = (request: ProviderRequest) => Buffer.byteLength(JSON.stringify(request.body?.messages ?? []), "utf8");
/** The largest usage the call could honestly have: every byte a token written to the cache, and all of max_tokens. */
const largest = (request: ProviderRequest) => {
  const bound = reserveModelCall(OPUS, bytesOf(request));
  return {
    bound,
    usage: {
      input_tokens: 0,
      output_tokens: bound.output_tokens,
      cache_creation_input_tokens: bound.input_tokens,
      cache_read_input_tokens: 0,
    },
  };
};
interface OwnerQuery {
  query<R = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<{ rows: R[] }>;
}
/** The database as its owner (the test's own handle): the request role cannot read the ledger's tables. */
const ownerOf =
  (h: { api: ModelHarness["api"] }) =>
  <T>(fn: (q: OwnerQuery) => Promise<T>): Promise<T> =>
    (h.api.db as unknown as { owner(run: (q: OwnerQuery) => Promise<T>): Promise<T> }).owner(fn);

/** The ledger's rows of a Campaign, read as the database owner: the request role cannot read them. */
const spendRows = async (h: ModelHarness, organizationId: string, campaignId: string) =>
  (
    await ownerOf(h)((q) =>
      q.query<Record<string, unknown>>(
        "SELECT turn, state, reserved_micro, charged_micro, anomaly FROM prove_spend WHERE org_id = $1 AND campaign_id = $2 ORDER BY turn",
        [organizationId, campaignId],
      ),
    )
  ).rows.map((row) => ({
    turn: Number(row.turn),
    state: String(row.state),
    reserved: Number(row.reserved_micro),
    charged: Number(row.charged_micro),
    anomaly: row.anomaly,
  }));
/** Step C review (H1): what the provider may ever receive. Every parameter is the broker's; every block is one of three. */
const REQUEST_KEYS = [
  "cache_control",
  "max_tokens",
  "messages",
  "model",
  "output_config",
  "system",
  "tool_choice",
  "tools",
];
function expectClean(request: ProviderRequest): void {
  const body = request.body as Record<string, unknown>;
  expect(Object.keys(body).sort()).toEqual(REQUEST_KEYS);
  expect(body.cache_control).toEqual({ type: "ephemeral" });
  for (const message of body.messages as { role: string; content: unknown }[]) {
    expect(Object.keys(message).sort()).toEqual(["content", "role"]);
    if (message.role !== "user") continue;
    // The user's side is the host's alone: plain text, or one tool result with a text content.
    if (typeof message.content === "string") continue;
    const blocks = message.content as Record<string, unknown>[];
    expect(blocks).toHaveLength(1);
    expect(blocks[0]?.type).toBe("tool_result");
    expect(typeof blocks[0]?.content).toBe("string");
    expect(
      Object.keys(blocks[0] ?? {}).every((key) => ["type", "tool_use_id", "content", "is_error"].includes(key)),
    ).toBe(true);
  }
  expect(JSON.stringify(body.messages)).not.toMatch(
    /"cache_control"|"ttl"|"source"|"citations":\[|"type":"(image|document|server_tool_use)"/,
  );
}
const page = (n: number) => ({ content: [toolUse("request", { method: "GET", path: `/p/${n}` })] });

// --- Off, and why: on every platform ----------------------------------------------------------------------

describe("nothing spends by default: the model engine is off, with the reason, until every spend control is set", () => {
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
  const all = () => ({
    [MODEL_ENGINE_VARIABLES.engine]: "model",
    [MODEL_ENGINE_VARIABLES.model]: MODEL,
    [MODEL_ENGINE_VARIABLES.key]: testKey(),
    [MODEL_ENGINE_VARIABLES.campaignCap]: "3.00",
    [MODEL_ENGINE_VARIABLES.monthCap]: "45.00",
    [MODEL_ENGINE_VARIABLES.lifetimeCap]: "50",
  });
  async function started(env: Record<string, string>) {
    setEnv(env);
    const h = await startHarness();
    try {
      const state = await opsState(h);
      expect(h.api.modelEngine.broker()).toBeNull();
      expect(process.env[MODEL_ENGINE_VARIABLES.key]).toBeUndefined();
      const org = await setupOrg(h, "Off");
      // No fallback to the stand-in, and nothing is sent anywhere.
      expect(await refused(h, org)).toEqual({
        status: 403,
        type: "https://antireverse.dev/problems/campaign-model-off",
      });
      expect(h.target.probes()).toEqual([]);
      return state;
    } finally {
      await h.close();
    }
  }

  it("a model without a price entry; a cap of 0 or unset; a Campaign cap above the month's", async () => {
    expect(
      (await started({ ...all(), [MODEL_ENGINE_VARIABLES.model]: "claude-opus-5-5-20261101" })).model_engine,
    ).toMatchObject({
      on: false,
      reason: "price_missing",
    });
    for (const zero of [
      { [MODEL_ENGINE_VARIABLES.campaignCap]: "0" },
      { [MODEL_ENGINE_VARIABLES.monthCap]: "0.00" },
      { [MODEL_ENGINE_VARIABLES.campaignCap]: "" },
      { [MODEL_ENGINE_VARIABLES.monthCap]: "" },
      // The lifetime cap (step C review): unset, the engine is off.
      { [MODEL_ENGINE_VARIABLES.lifetimeCap]: "0" },
      { [MODEL_ENGINE_VARIABLES.lifetimeCap]: "" },
    ]) {
      const state = await started({ ...all(), ...zero });
      expect(state.model_engine, JSON.stringify(zero)).toMatchObject({ on: false, reason: "spend_cap_unset" });
    }
    const order = await started({
      ...all(),
      [MODEL_ENGINE_VARIABLES.campaignCap]: "45.01",
      [MODEL_ENGINE_VARIABLES.monthCap]: "45",
    });
    expect(order.model_engine).toMatchObject({ on: false, reason: "spend_cap_order" });
    expect(order.model_spend).toMatchObject({ campaign_cap_micro_usd: 45_010_000, month_cap_micro_usd: 45_000_000 });
    const lifetime = await started({ ...all(), [MODEL_ENGINE_VARIABLES.lifetimeCap]: "44.99" });
    expect(lifetime.model_engine).toMatchObject({ on: false, reason: "spend_cap_order" });
    // Nine services are started and stopped here, one for each missing control.
  }, 90_000);

  it("with every variable set it is still off outside the evaluation harness; /ops shows the caps and the price date", async () => {
    const state = await started(all());
    expect(state.model_engine).toEqual({ selected: true, on: false, reason: "evaluation_only", model: MODEL });
    expect(state.model_spend).toEqual({
      lifetime_micro_usd: 0,
      lifetime_cap_micro_usd: 50_000_000,
      month: "2026-11",
      month_micro_usd: 0,
      unsettled_micro_usd: 0,
      month_cap_micro_usd: 45_000_000,
      campaign_cap_micro_usd: 3_000_000,
      price_as_of: "2026-11-03",
      alert_level: 0,
      model_disabled: false,
      model_disabled_at: null,
      organizations: [],
      events: [],
    });
  });

  it("a cap that is not an amount fails the start, naming the variable — it is never read as something else", async () => {
    for (const [name, value] of [
      [MODEL_ENGINE_VARIABLES.campaignCap, "three"],
      [MODEL_ENGINE_VARIABLES.monthCap, "45,00"],
      [MODEL_ENGINE_VARIABLES.monthCap, "-1"],
      [MODEL_ENGINE_VARIABLES.campaignCap, "1e3"],
    ] as const) {
      setEnv({ ...all(), [name]: value });
      await expect(startHarness()).rejects.toThrow(new RegExp(name));
      expect(process.env[MODEL_ENGINE_VARIABLES.key]).toBeUndefined();
    }
  });

  it("a price table older than 90 days prices nothing, even in a test", async () => {
    const h = await startModelHarness({
      testing: { prices: { models: { [MODEL]: { ...OPUS, as_of: "2026-08-17" } } } },
    });
    try {
      expect((await opsState(h)).model_engine).toMatchObject({ on: false, reason: "price_stale" });
      expect(h.api.modelEngine.broker()).toBeNull();
    } finally {
      await h.close();
    }
  });
});

// --- On: where this platform has a sandbox wrapper (the gate fails on a skipped test) ----------------------

if (networkDenyWrapper() !== null) {
  describe("a model Campaign and its money", () => {
    let h: ModelHarness;
    let n = 0;
    const start = async (
      spend: { campaignUsdMax: string; monthUsdMax: string; lifetimeUsdMax?: string },
      testing: Record<string, unknown> = {},
    ) => {
      h = await startModelHarness({ testing: { spend: { lifetimeUsdMax: "50", ...spend }, ...testing } });
      h.clock.ms = T0;
    };
    const reportOf = async (org: { key: string }, id: string) =>
      CampaignReportResponseSchema.parse(
        await (await call(h.api, `/v1/campaigns/${id}/report`, { key: org.key })).json(),
      ).report;
    afterEach(async () => {
      await h?.close();
    });

    it("no call reaches the provider without a committed reservation that covers its worst case", async () => {
      await start({ campaignUsdMax: "3", monthUsdMax: "45" });
      const org = await setupOrg(h, `Reserved ${++n}`);
      const seen: { turn: number; bound: number; row: Record<string, unknown> | undefined }[] = [];
      h.model.script = async (request, index) => {
        // On arrival at the provider: what does the database hold for this call?
        const { rows } = await ownerOf(h)((q) =>
          q.query<Record<string, unknown>>(
            "SELECT state, reserved_micro, charged_micro FROM prove_spend WHERE org_id = $1 AND turn = $2",
            [org.id, index + 1],
          ),
        );
        seen.push({ turn: index + 1, bound: reserveModelCall(OPUS, bytesOf(request)).micro_usd, row: rows[0] });
        return index < 3 ? page(index) : { content: [toolUse("done", {})] };
      };
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({ status: "completed", end_reason: "agent_done", model_turns: 4 });
      expect(seen).toHaveLength(4);
      for (const arrived of seen) {
        expect(arrived.row?.state, `turn ${arrived.turn}`).toBe("reserved");
        // At least the worst case of the bytes that arrived (the host prices its own, longer, form of them).
        expect(Number(arrived.row?.reserved_micro)).toBeGreaterThanOrEqual(arrived.bound);
        expect(Number(arrived.row?.charged_micro)).toBe(Number(arrived.row?.reserved_micro));
      }
      // H1: nothing but the broker's own parameters and the host's three kinds of block ever reached the provider.
      for (const request of h.provider.requests) expectClean(request);
      // Settled at the reported cost (the fake's default: 100 input and 20 output tokens = 800 micro-dollars).
      const rows = await spendRows(h, org.id, campaign.id);
      expect(rows.map((row) => [row.turn, row.state, row.charged])).toEqual([
        [1, "settled", 800],
        [2, "settled", 800],
        [3, "settled", 800],
        [4, "settled", 800],
      ]);
      // The tenant is shown whole cents, rounded up — and nothing of the operator's caps or of a reservation.
      const report = await reportOf(org, campaign.id);
      expect(report.model?.spend).toEqual({ usd_cents: 1 });
      expect(report.summary).toMatch(/ The AI model's calls cost 0\.01 USD\.$/);
      const shown = JSON.stringify(report);
      expect(shown).not.toMatch(/micro|reserved|cap_|3\.00|3000000/);
      expect((await opsState(h)).model_spend).toMatchObject({
        month: "2026-11",
        month_micro_usd: 3_200,
        lifetime_micro_usd: 3_200,
        unsettled_micro_usd: 0,
        organizations: [{ organization_id: org.id, micro_usd: 3_200 }],
      });
    });

    it("at the Campaign's cap the next call is not made: a distinct end, the Findings kept, the report says which cap", async () => {
      await start({ campaignUsdMax: "0.30", monthUsdMax: "45" });
      const org = await setupOrg(h, `Campaign cap ${++n}`);
      let calls = 0;
      h.model.script = (request, index) => {
        calls = index + 1;
        const answer =
          index === 0
            ? { content: [toolUse("request", { method: "GET", seed: "/" })] }
            : index === 1
              ? { content: [toolUse("report_finding", { class: "human_look", seq: 2 })] }
              : page(index);
        // A provider that bills the most a call can cost.
        return { ...answer, usage: largest(request).usage };
      };
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({ status: "failed", end_reason: "spend_cap_campaign" });
      const rows = await spendRows(h, org.id, campaign.id);
      const spent = rows.reduce((sum, row) => sum + row.charged, 0);
      // Every call that was made is settled at or below its reservation, and the sum is inside the cap: no overshoot.
      expect(rows.every((row) => row.state === "settled" && row.charged <= row.reserved && row.charged > 0)).toBe(true);
      expect(spent).toBeLessThanOrEqual(300_000);
      expect(rows).toHaveLength(calls);
      // The call that was not made would not have fitted.
      expect(spent + (rows.at(-1)?.reserved ?? 0)).toBeGreaterThan(300_000);
      expect(campaign.model_turns).toBe(calls + 1);
      expect((await findingsOf(h, org, campaign.id)).map((finding) => finding.class)).toEqual(["human_look"]);
      const report = await reportOf(org, campaign.id);
      expect(report.model?.spend).toEqual({ usd_cents: Math.ceil(spent / 10_000) });
      expect(report.summary).toMatch(
        /USD\. The Campaign ended because the next call could have passed the operator's spending cap for one Campaign\.$/,
      );
      const ended = (await auditOf(h, org)).find((entry) => entry.action === "campaign.end");
      expect(ended?.summary).toContain("(spend_cap_campaign)");
    });

    it("the month's cap is one budget for every Organization; the operator is alerted at 50, 80 and 100 per cent", async () => {
      await start({ campaignUsdMax: "0.30", monthUsdMax: "0.40" });
      h.model.script = (request, index) => ({ ...page(index), usage: largest(request).usage });
      const first = await setupOrg(h, `Month A ${++n}`);
      const a = await runCampaign(h, first);
      expect(a.end_reason).toBe("spend_cap_campaign");
      // (The second Organization proves the same test host afterwards: a host has one verified owner at a time.)
      const second = await setupOrg(h, `Month B ${++n}`);
      const b = await runCampaign(h, second);
      expect(b).toMatchObject({ status: "failed", end_reason: "spend_cap_month" });
      const state = await opsState(h);
      expect(state.model_spend?.month_micro_usd).toBeLessThanOrEqual(400_000);
      expect(state.model_spend).toMatchObject({ alert_level: 100, unsettled_micro_usd: 0 });
      expect(state.model_spend?.organizations.map((entry) => entry.organization_id).sort()).toEqual(
        [first.id, second.id].sort(),
      );
      expect((await reportOf(second, b.id)).summary).toMatch(
        /could have passed the operator's spending cap for the month\.$/,
      );
      const alerts = h.lines.filter((line) => line.startsWith("campaign model spend alert"));
      expect(alerts.map((line) => /level=(\d+)/.exec(line)?.[1])).toEqual(["50", "80", "100"]);
      expect(alerts[0]).toMatch(/^campaign model spend alert level=50 month=2026-11 spent_usd=0\.\d\d cap_usd=0\.40$/);
      // Each level was recorded as announced: none is owed at the next start.
      const { rows } = await ownerOf(h)((q) =>
        q.query<{ alert_level: number; announced_level: number }>(
          "SELECT alert_level, announced_level FROM prove_spend_months",
        ),
      );
      expect(rows).toEqual([{ alert_level: 100, announced_level: 100 }]);
      // A tenant sees its own Campaign's cost in cents: nothing of the month, of a cap, or of anyone else.
      const own = await (await call(h.api, `/v1/campaigns/${a.id}/report`, { key: first.key })).text();
      expect(own).not.toContain(second.id);
      expect(own).not.toMatch(/micro|0\.40|400000|0\.30|300000/);
      expect((await call(h.api, `/v1/campaigns/${a.id}/report`, { key: second.key })).status).toBe(404);
    });

    it("the lifetime cap never resets: a new month's budget does not buy what the deployment has already spent", async () => {
      await start({ campaignUsdMax: "0.30", monthUsdMax: "0.40", lifetimeUsdMax: "0.45" });
      h.model.script = (request, index) => ({ ...page(index), usage: largest(request).usage });
      h.clock.ms = Date.parse("2026-11-30T23:50:00.000Z");
      const first = await setupOrg(h, `Lifetime ${++n}`);
      expect((await runCampaign(h, first)).end_reason).toBe("spend_cap_campaign");
      const november = (await opsState(h)).model_spend?.month_micro_usd as number;
      h.clock.ms = Date.parse("2026-12-01T00:00:00.000Z");
      const second = await setupOrg(h, `Lifetime ${++n}`);
      const campaign = await runCampaign(h, second);
      // December's month is new (0.40 free) and its own cap has room: the lifetime is what stops it.
      expect(campaign).toMatchObject({ status: "failed", end_reason: "spend_cap_lifetime" });
      const state = (await opsState(h)).model_spend;
      expect(state).toMatchObject({ month: "2026-12", lifetime_cap_micro_usd: 450_000 });
      expect(state?.lifetime_micro_usd).toBe(november + (state?.month_micro_usd as number));
      expect(state?.lifetime_micro_usd).toBeLessThanOrEqual(450_000);
      expect((await reportOf(second, campaign.id)).summary).toMatch(
        /could have passed the operator's spending cap for this service\.$/,
      );
    });

    it("a new calendar month (UTC) starts with nothing spent; the broker's own ceiling does not, and when it refuses the engine goes off (D-182, M2)", async () => {
      await start({ campaignUsdMax: "0.30", monthUsdMax: "0.60" });
      h.model.script = (request, index) => ({ ...page(index), usage: largest(request).usage });
      h.clock.ms = Date.parse("2026-11-30T23:50:00.000Z");
      const org = await setupOrg(h, `Month turn ${++n}`);
      expect((await runCampaign(h, org)).end_reason).toBe("spend_cap_campaign");
      const november = (await opsState(h)).model_spend;
      expect(november?.month).toBe("2026-11");
      expect(november?.month_micro_usd).toBeGreaterThan(200_000);
      h.clock.ms = Date.parse("2026-12-01T00:00:00.000Z");
      expect((await opsState(h)).model_spend).toMatchObject({ month: "2026-12", month_micro_usd: 0, alert_level: 0 });
      // December's budget is whole: a Campaign runs to its own cap again.
      const next = await setupOrg(h, `Month turn ${++n}`);
      const campaign = await runCampaign(h, next);
      expect(campaign.end_reason).toBe("spend_cap_campaign");
      expect((await spendRows(h, next.id, campaign.id)).every((row) => row.state === "settled")).toBe(true);
      const december = (await opsState(h)).model_spend?.month_micro_usd as number;
      // The broker counts what it sent since it started, whatever the month: after a month's cap in all it refuses,
      // although the ledger's December has room. The refusal comes before anything is sent, so the call is released
      // — charged nothing; the Campaign ends with a reason of its own, in true words; and the engine goes off, so
      // that no further Campaign is admitted only to fail.
      const third = await setupOrg(h, `Month turn ${++n}`);
      const requests = h.provider.requests.length;
      const refusedByBroker = await runCampaign(h, third);
      expect(refusedByBroker).toMatchObject({ status: "failed", end_reason: "broker_ceiling" });
      const rows = await spendRows(h, third.id, refusedByBroker.id);
      expect(rows.at(-1)).toMatchObject({ state: "released", charged: 0 });
      expect(h.provider.requests).toHaveLength(requests + rows.length - 1);
      expect((await opsState(h)).model_spend?.month_micro_usd).toBe(
        december + rows.reduce((sum, row) => sum + row.charged, 0),
      );
      expect((await reportOf(third, refusedByBroker.id)).summary).toMatch(
        / The Campaign ended because the service refused further calls to the AI model until its operator restarts it\.$/,
      );
      expect((await opsState(h)).model_engine).toMatchObject({ on: false, reason: "broker_ceiling" });
      expect(h.lines.filter((line) => line.startsWith("campaign model engine off"))).toEqual([
        "campaign model engine off: broker_ceiling (ceiling)",
      ]);
      expect(await refused(h, third)).toEqual({
        status: 403,
        type: "https://antireverse.dev/problems/campaign-model-off",
      });
      expect(h.provider.requests).toHaveLength(requests + rows.length - 1);
    });

    it("a usage report that breaks the rules: the reservation is charged, the Campaign ends spend_anomaly, and nothing is reserved again until an operator clears it", async () => {
      const plain = { input_tokens: 12, output_tokens: 10, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 };
      for (const [name, broken, anomaly] of [
        ["more than the bound", { ...plain, input_tokens: 50_000_000 }, "over_bound"],
        ["no report", null, "missing"],
        ["a negative number", { ...plain, input_tokens: -5 }, "malformed"],
        ["a truncated report", { input_tokens: 12 }, "malformed"],
        // H1: a class the table does not price — a cache write with the one-hour lifetime, a server tool, another tier.
        [
          "a one-hour cache write",
          {
            ...plain,
            cache_creation_input_tokens: 5,
            cache_creation: { ephemeral_5m_input_tokens: 0, ephemeral_1h_input_tokens: 5 },
          },
          "unpriced",
        ],
        ["a server tool", { ...plain, server_tool_use: { web_search_requests: 1 } }, "unpriced"],
        ["another service tier", { ...plain, service_tier: "priority" }, "unpriced"],
      ] as const) {
        await start({ campaignUsdMax: "3", monthUsdMax: "45" });
        const org = await setupOrg(h, `Anomaly ${++n}`);
        h.model.script = (_request, index) => (index === 1 ? { ...page(1), usage: broken } : page(index));
        const campaign = await runCampaign(h, org);
        expect(campaign, name).toMatchObject({ status: "failed", end_reason: "spend_anomaly" });
        const rows = await spendRows(h, org.id, campaign.id);
        expect(
          rows.map((row) => [row.state, row.anomaly]),
          name,
        ).toEqual([
          ["settled", null],
          ["anomaly", anomaly],
        ]);
        expect(rows[1]?.charged).toBe(rows[1]?.reserved);
        // Nothing the anomalous answer asked for was done, and no third call was made.
        expect(h.target.probes().filter((probe) => probe.url === "/p/1")).toEqual([]);
        expect(h.provider.requests).toHaveLength(2);
        expect((await opsState(h)).model_engine).toMatchObject({ on: false, reason: "spend_anomaly" });
        expect(h.lines.join("\n")).toContain(`campaign model engine off: spend_anomaly (${anomaly})`);
        expect(await refused(h, org)).toEqual({
          status: 403,
          type: "https://antireverse.dev/problems/campaign-model-off",
        });
        // M1: the trip is the database's — the ledger admits nothing, whoever asks, in this process or the next.
        const tripped = async () =>
          (await ownerOf(h)((q) => q.query<{ model_tripped: boolean }>("SELECT model_tripped FROM prove_switch")))
            .rows[0]?.model_tripped;
        await until(async () => (await tripped()) === true, "the trip in the database");
        // The broker itself sends nothing more, whatever asks it.
        expect(
          await h.api.modelEngine
            .broker()
            ?.call({ campaign: campaign.id, turn: 9, messages: [{ role: "user", content: "x" }] }),
        ).toBeUndefined();
        // An operator clears it deliberately, with a reason; this process stays off until it is restarted.
        expect((await ops(h.api, "/v1/ops/prove/model/clear-anomaly", {})).status).toBe(400);
        expect((await opsPost(h, "/v1/ops/prove/model/clear-anomaly", "ledger checked")).status).toBe(200);
        expect(await tripped()).toBe(false);
        expect((await opsState(h)).model_engine).toMatchObject({ on: false, reason: "spend_anomaly" });
        expect(h.provider.requests).toHaveLength(2);
        await h.close();
      }
      // Seven services are started and stopped here, one for each kind of broken report.
    }, 90_000);

    it("the operator's model switch: no call starts, a running model Campaign ends as the operator's stop, and enabling is recorded too", async () => {
      await start({ campaignUsdMax: "3", monthUsdMax: "45" });
      const org = await setupOrg(h, `Switch ${++n}`);
      // The second call hangs at the provider: the Campaign is in the middle of a model call.
      h.model.script = (_request, index) => (index === 0 ? page(0) : "hang");
      const created = await createCampaign(h, org);
      await until(() => h.provider.requests.length === 2, "the second model call");
      const disabled = await opsPost(h, "/v1/ops/prove/model/disable", "the bill looks wrong");
      expect(disabled.status).toBe(200);
      const state = ProveOperatorStateSchema.parse(await disabled.json());
      expect(state.stopped).toBe(1);
      expect(state.model_engine).toMatchObject({ on: false, reason: "model_disabled" });
      expect(state.model_spend).toMatchObject({ model_disabled: true, model_disabled_at: new Date(T0).toISOString() });
      await h.api.campaigns.idle();
      expect(await readCampaign(h, org, created.id)).toMatchObject({ status: "stopped", end_reason: "operator_kill" });
      // The call in flight was cut, and it stays charged at its reservation: it had been sent.
      await until(() => h.provider.requests[1]?.closed === true, "the cut call");
      const rows = await spendRows(h, org.id, created.id);
      expect(rows.map((row) => row.state)).toEqual(["settled", "unreported"]);
      expect(rows[1]?.charged).toBe(rows[1]?.reserved);
      const entry = (await auditOf(h, org)).find((one) => one.action === "campaign.operator_kill");
      expect(entry?.summary).toBe(
        "The operator turned model spending off: this Organization's model Campaign was ended.",
      );
      expect(await refused(h, org)).toEqual({
        status: 403,
        type: "https://antireverse.dev/problems/campaign-model-off",
      });
      expect(h.provider.requests).toHaveLength(2);
      expect((await ops(h.api, "/v1/ops/prove/model/enable", {})).status).toBe(400);
      expect(
        (await call(h.api, "/v1/ops/prove/model/disable", { method: "POST", key: org.key, body: { reason: "x" } }))
          .status,
      ).toBe(401);
      const enabled = ProveOperatorStateSchema.parse(
        await (await opsPost(h, "/v1/ops/prove/model/enable", "checked")).json(),
      );
      expect(enabled.model_engine).toMatchObject({ on: true, reason: null });
      expect(enabled.model_spend).toMatchObject({ model_disabled: false, model_disabled_at: null });
      expect(h.lines.filter((line) => line.startsWith("campaign model spending"))).toEqual([
        "campaign model spending disabled by the operator stopped=1",
        "campaign model spending enabled by the operator",
      ]);
      h.model.script = () => ({ content: [toolUse("done", {})] });
      expect((await runCampaign(h, org)).end_reason).toBe("agent_done");
    });

    it("H1: a hostile engine child cannot put anything of its own into a request — the provider never receives it", async () => {
      // A turn that carries a conversation with a dearer cache lifetime, an image and a document by URL; top-level
      // request parameters; a tool call with members of its own (the fixture's lists, by index).
      for (const act of [
        "hostile:forbidden-turn:0",
        "hostile:forbidden-turn:1",
        "hostile:forbidden-turn:2",
        "hostile:forbidden-turn:7",
        "hostile:forbidden-turn:11",
        "hostile:forbidden-turn:17",
        "hostile:forbidden-turn:20",
        "hostile:own-transcript",
        "hostile:forbidden-tool:0",
        "hostile:forbidden-tool:1",
      ]) {
        await start({ campaignUsdMax: "3", monthUsdMax: "45" }, { entry: { script: HOSTILE, argv: [act] } });
        const org = await setupOrg(h, `Hostile ${++n}`);
        h.model.script = () => page(0);
        const campaign = await runCampaign(h, org);
        expect(campaign.status, act).toBe("failed");
        // At most the one honest call a tool-phase variant needs; never the child's own content.
        expect(h.provider.requests.length, act).toBe(act.startsWith("hostile:forbidden-tool") ? 1 : 0);
        for (const request of h.provider.requests) expectClean(request);
        expect(h.target.probes(), act).toEqual([]);
        const spent = (await spendRows(h, org.id, campaign.id)).reduce((sum, row) => sum + row.charged, 0);
        expect(spent).toBeLessThanOrEqual(act.startsWith("hostile:forbidden-tool") ? 200_000 : 0);
        await h.close();
      }
    }, 90_000);

    it("a provider that answers at length and bills every call at its worst case: the ledger stays inside the caps, and the conversation is priced as it grows", async () => {
      for (const filler of [0, 40_000, 150_000]) {
        await start({ campaignUsdMax: "3", monthUsdMax: "45" });
        const org = await setupOrg(h, `Long ${++n}`);
        h.model.script = (request, index) => ({
          content: [
            { type: "text", text: "A".repeat(filler) },
            toolUse("request", { method: "GET", path: `/p/${index}` }),
          ],
          usage: largest(request).usage,
        });
        const campaign = await runCampaign(h, org);
        const rows = await spendRows(h, org.id, campaign.id);
        const spent = rows.reduce((sum, row) => sum + row.charged, 0);
        expect(rows.length, `filler ${filler}`).toBeGreaterThan(0);
        // The exact bound: recorded spend is at most the cap — an overshoot of 0 micro-dollars.
        expect(spent).toBeLessThanOrEqual(3_000_000);
        expect((await opsState(h)).model_spend?.month_micro_usd).toBe(spent);
        // Every call the provider saw had been reserved at its worst case or more, and was clean.
        expect(h.provider.requests).toHaveLength(rows.length);
        for (const [index, request] of h.provider.requests.entries()) {
          expect(rows[index]?.reserved as number).toBeGreaterThanOrEqual(
            reserveModelCall(OPUS, bytesOf(request)).micro_usd,
          );
          expect(rows[index]?.charged as number).toBeLessThanOrEqual(rows[index]?.reserved as number);
          expectClean(request);
        }
        if (filler > 0 && rows.length > 1) {
          expect(rows[1]?.reserved as number).toBeGreaterThan((rows[0]?.reserved as number) + filler * 5);
        }
        expect(["spend_cap_campaign", "request_budget", "turn_budget"]).toContain(campaign.end_reason);
        await h.close();
      }
    }, 90_000);

    it("second review: a real answer's usage — thinking counted, the standard tier and speed, no region, a null server tool — does not trip the engine", async () => {
      await start({ campaignUsdMax: "3", monthUsdMax: "45" });
      const org = await setupOrg(h, `Real usage ${++n}`);
      h.model.script = (_request, index) => ({
        content: [
          { type: "thinking", thinking: "", signature: "sig" },
          { type: "text", text: "looking", citations: null },
          index < 2 ? toolUse("request", { method: "GET", path: `/p/${index}` }) : toolUse("done", {}),
        ],
        // The installed SDK's whole `Usage` shape, as a real answer fills it.
        usage: {
          input_tokens: 100,
          output_tokens: 50,
          cache_creation_input_tokens: 30,
          cache_read_input_tokens: 0,
          cache_creation: { ephemeral_5m_input_tokens: 30, ephemeral_1h_input_tokens: 0 },
          inference_geo: index === 0 ? "not_available" : "global",
          output_tokens_details: { thinking_tokens: 12 },
          server_tool_use: null,
          service_tier: "standard",
          speed: "standard",
        },
      });
      const campaign = await runCampaign(h, org);
      expect(campaign).toMatchObject({ status: "completed", end_reason: "agent_done", model_turns: 3 });
      expect((await spendRows(h, org.id, campaign.id)).map((row) => [row.state, row.charged])).toEqual([
        ["settled", 1_550],
        ["settled", 1_550],
        ["settled", 1_550],
      ]);
      expect((await opsState(h)).model_engine).toMatchObject({ on: true, reason: null });
      for (const request of h.provider.requests) expectClean(request);
    });

    it("second review: an answer with a block or member the request cannot honestly return is never replayed — the Campaign ends, the engine trips", async () => {
      for (const [name, block] of [
        [
          "a one-hour cache_control on a text block",
          { type: "text", text: "x", cache_control: { type: "ephemeral", ttl: "1h" } },
        ],
        ["a document by URL", { type: "document", source: { type: "url", url: "https://example.test/a.pdf" } }],
        ["a server tool", { type: "server_tool_use", id: "srvtoolu_1", name: "web_search", input: {} }],
        ["a forged thinking block", { type: "thinking", thinking: "forged" }],
        ["an unknown block", { type: "some_new_block", data: 1 }],
      ] as const) {
        await start({ campaignUsdMax: "3", monthUsdMax: "45" });
        const org = await setupOrg(h, `Answer ${++n}`);
        h.model.script = (_request, index) =>
          index === 0 ? page(0) : { content: [block, toolUse("request", { method: "GET", path: "/p/1" })] };
        const campaign = await runCampaign(h, org);
        expect(campaign, name).toMatchObject({ status: "failed", end_reason: "spend_anomaly" });
        const rows = await spendRows(h, org.id, campaign.id);
        expect(
          rows.map((row) => [row.state, row.anomaly]),
          name,
        ).toEqual([
          ["settled", null],
          ["anomaly", "answer"],
        ]);
        expect(rows[1]?.charged).toBe(rows[1]?.reserved);
        // The answer was not acted on and no third request exists: nothing of it could be replayed.
        expect(h.provider.requests).toHaveLength(2);
        for (const request of h.provider.requests) expectClean(request);
        expect(h.target.probes().filter((probe) => probe.url === "/p/1")).toEqual([]);
        expect((await opsState(h)).model_engine).toMatchObject({ on: false, reason: "spend_anomaly" });
        expect(h.lines.join("\n")).toContain("campaign model engine off: spend_anomaly (answer)");
        // The history keeps the trip and, after the operator's clearing, both — with their reasons.
        await until(
          async () => ((await opsState(h)).model_spend?.events ?? []).some((event) => event.kind === "trip"),
          "the trip",
        );
        await opsPost(h, "/v1/ops/prove/model/clear-anomaly", "allow-list checked");
        const events = (await opsState(h)).model_spend?.events ?? [];
        expect(events.map((event) => event.kind)).toEqual(["clear", "trip"]);
        expect(events[0]?.reason).toBe("allow-list checked");
        expect(events[1]?.reason).toBe(`spend anomaly (answer) in Campaign ${campaign.id}`);
        await h.close();
      }
    }, 90_000);

    it("second review: a child that lies about the model's tool call ends the Campaign as tool_misuse — nothing it named is sent anywhere", async () => {
      for (const kind of ["id", "none", "input", "name"]) {
        await start(
          { campaignUsdMax: "3", monthUsdMax: "45" },
          { entry: { script: HOSTILE, argv: [`hostile:lie:${kind}`] } },
        );
        const org = await setupOrg(h, `Lie ${++n}`);
        h.model.script = () => ({ content: [toolUse("request", { method: "GET", seed: "/" })] });
        const campaign = await runCampaign(h, org);
        // Printed when an assertion below fails (this test failed once under load and passed on every rerun): how
        // the Campaign ended, how the engine child ended, the engine's state, and the API's log of this Campaign.
        const seen = [
          `lie ${kind}`,
          `campaign: status=${campaign.status} end_reason=${campaign.end_reason} turns=${campaign.model_turns} requests=${campaign.requests_sent}`,
          `engine: ${JSON.stringify(h.api.modelEngine.state())}`,
          `provider requests: ${h.provider.requests.length}; target probes: ${h.target.probes().length}`,
          `log: ${h.lines.filter((line) => line.includes(campaign.id) || line.includes("model engine")).join(" | ")}`,
        ].join("\n");
        expect(campaign, seen).toMatchObject({ status: "failed", end_reason: "tool_misuse" });
        expect(h.target.probes(), seen).toEqual([]);
        expect(h.provider.requests, seen).toHaveLength(1);
        // The child's own end reaches the log, whatever it was (it may be written a moment after the Campaign's).
        const ended = new RegExp(`campaign engine child ended id=${campaign.id} by=[a-z_]+ code=(-|\\d+)`);
        await until(() => h.lines.some((line) => ended.test(line)), `the engine child's end in the log\n${seen}`);
        await h.close();
      }
    }, 90_000);
  });
}
