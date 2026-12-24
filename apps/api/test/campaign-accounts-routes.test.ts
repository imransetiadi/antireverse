import {
  CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
  type CampaignAccount,
  type CampaignCoverage,
  CampaignReportResponseSchema,
  CampaignResponseSchema,
  campaignAuthorisationPhrase,
  confirmationPhrase,
  RulesOfEngagementResponseSchema,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
  scanReportLimits,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { rulesOfEngagementSha256 } from "@antireverse/protocol/server";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { Resolver } from "../src/prove/verify.ts";
import { auditEntriesAfter } from "../src/stores/audit.ts";
import { claimCampaign, endCampaign } from "../src/stores/campaigns.ts";
import { bearer, createOrganization, expectProblem, json, makeTestApi, type TestApi, withReason } from "./helpers.ts";

// Slice 55: test accounts over the routes, with a runner that takes nothing: what the signed Rules must say, that the
// credentials go to the runner's memory and to no answer, row or entry, and that a launch that fails leaves none.

const NOW = new Date("2026-11-16T10:00:00.000Z");
const HOST = "shop.acme-shop.io";
const SECRET = "made-up-credential";
const A = { header: "Authorization", value: `Bearer ${SECRET}-of-a` };
const B = { header: "X-API-Key", value: `${SECRET}-of-b` };

const held = new Map<string, readonly CampaignAccount[]>();
const seen: string[] = [];
const txt = new Map<string, string[][]>();
const resolver: Resolver = {
  async txt(name) {
    return txt.get(name) ?? [];
  },
  async addresses() {
    throw new Error("not used");
  },
};
const service: CampaignService = {
  enabled: true,
  creates: SCANNER_ENGINE,
  wake: () => {},
  abort: async () => {},
  isActive: () => false,
  cut: async () => {},
  operatorStop: async () => 0,
  activeCount: async () => 0,
  hold(id, accounts) {
    held.set(id, accounts);
    seen.push(id);
  },
  release: (id) => void held.delete(id),
};
let api: TestApi;
let n = 0;

const start = (campaigns: CampaignService) =>
  makeTestApi({
    now: () => NOW,
    prove: { resolver, fetcher: async () => ({ ok: false as const, reason: "status" as const }) },
    campaigns,
  });

beforeAll(async () => {
  api = await start(service);
});
afterAll(async () => {
  await api.close();
});
beforeEach(() => {
  held.clear();
  seen.length = 0;
});

async function organization(rules: Record<string, unknown> = { accounts: "allowed" }, on: TestApi = api) {
  const created = await createOrganization(on, `Accounts ${++n}`);
  const headers = { ...bearer(created.admin_key.key), ...withReason() };
  const post = (path: string, body: unknown) => on.app.request(path, json(body, headers));
  const added = TargetResponseSchema.parse(await (await post("/v1/targets", { host: HOST })).json());
  txt.set(added.verification.dns_name, [[added.verification.dns_value]]);
  await post(`/v1/targets/${added.target.id}/verify`, {});
  const content = {
    scope: [added.target.id],
    exclusions: [],
    intensity: "safe-active" as const,
    window: {
      days: ["mon" as const, "tue" as const, "wed" as const, "thu" as const, "fri" as const],
      from: "00:00",
      to: "24:00",
    },
    contacts: ["security@acme.test"],
  };
  const signed = await post("/v1/rules-of-engagement", {
    ...content,
    ...rules,
    confirm: confirmationPhrase("safe-active"),
  });
  expect(signed.status).toBe(201);
  const id = created.organization.id;
  return {
    id,
    content,
    version: RulesOfEngagementResponseSchema.parse(await signed.json()).version,
    create: (over: Record<string, unknown> = {}) =>
      post("/v1/campaigns", {
        target_id: added.target.id,
        intensity: "safe-active",
        confirm: campaignAuthorisationPhrase(HOST),
        staging: true,
        ...over,
      }),
    get: async (path: string) => (await on.app.request(path, { headers })).json(),
    entries: () => on.db.tx({ organizationId: id }, (q) => auditEntriesAfter(q, 0, 1000)),
  };
}

describe("the Rules of Engagement and test accounts (D-390)", () => {
  it("signed with the box they say so in the version, the hash and the audit entry; without it nothing changes", async () => {
    const allowed = await organization();
    expect(allowed.version.accounts).toBe("allowed");
    expect(allowed.version.content_sha256).toBe(rulesOfEngagementSha256({ ...allowed.content, accounts: "allowed" }));
    expect(JSON.stringify(await allowed.entries())).toContain("test accounts allowed");
    const plain = await organization({});
    expect(plain.version).not.toHaveProperty("accounts");
    expect(plain.version.content_sha256).toBe(rulesOfEngagementSha256(plain.content));
    expect(JSON.stringify(await plain.entries())).not.toContain("test accounts");
  });

  it("without it a launch with accounts is refused, and one without accounts is not", async () => {
    const org = await organization({ queries: "allowed" });
    const problem = await expectProblem(await org.create({ accounts: [A] }), 409);
    expect(problem).toMatchObject({ reason: "campaign-accounts-not-allowed" });
    expect(problem.detail).toContain("do not allow test accounts");
    expect(held.size).toBe(0);
    expect((await org.create()).status).toBe(202);
    expect(seen.length).toBeLessThanOrEqual(1);
  });
});

describe("a launch with test accounts", () => {
  it("hands the credentials to the runner under the Campaign's id, and shows and stores the headers' names only", async () => {
    const org = await organization();
    const made = await org.create({ accounts: [A, B] });
    expect(made.status).toBe(202);
    const text = await made.text();
    const { campaign } = CampaignResponseSchema.parse(JSON.parse(text));
    expect(campaign).toMatchObject({
      status: "queued",
      notice: CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
      accounts: [
        { name: "A", header: "authorization" },
        { name: "B", header: "x-api-key" },
      ],
    });
    expect([...held]).toEqual([
      [
        campaign.id,
        [
          { header: "authorization", value: A.value },
          { header: "x-api-key", value: B.value },
        ],
      ],
    ]);
    const entries = await org.entries();
    expect(entries.at(-1)?.summary).toContain(
      "The creator gave 2 test accounts (headers authorization and x-api-key); the credentials are not stored.",
    );
    const answers = [
      text,
      await org.get("/v1/campaigns"),
      await org.get(`/v1/campaigns/${campaign.id}`),
      await org.get(`/v1/campaigns/${campaign.id}/report`),
      entries,
    ];
    expect(JSON.stringify(answers)).not.toContain(SECRET);
    // Every table, as text.
    const tables = await api.db.owner((q) =>
      q.query<{ name: string }>("SELECT tablename AS name FROM pg_tables WHERE schemaname = 'public'"),
    );
    expect(tables.rows.length).toBeGreaterThan(20);
    for (const { name } of tables.rows) {
      const { rows } = await api.db.owner((q) =>
        q.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${name}" t WHERE t::text LIKE $1`, [`%${SECRET}%`]),
      );
      expect(rows[0]?.n, name).toBe(0);
    }
  });

  it("is refused by an engine that would not use them", async () => {
    const { hold: _hold, ...holdsNone } = service;
    for (const other of [{ ...service, creates: STAND_IN_ENGINE }, holdsNone]) {
      const its = await start(other);
      const org = await organization(undefined, its);
      const problem = await expectProblem(await org.create({ accounts: [A] }), 400);
      expect(problem.errors?.map((error) => error.path)).toEqual(["accounts"]);
      expect(seen).toEqual([]);
      await its.close();
    }
  });

  it("an account that is none is refused at its field, and the answer does not repeat the value", async () => {
    const org = await organization();
    for (const [accounts, path] of [
      [[{ header: "host", value: A.value }], "accounts.0.header"],
      [[A, { header: "cookie", value: SECRET }], "accounts.1.value"],
      [[{ ...A, value: `${A.value}\r\nx: y` }], "accounts.0.value"],
      [[A, A], "accounts"],
      [[A, B, B], "accounts"],
      [[], "accounts"],
      [A.value, "accounts"],
    ] as const) {
      const response = await org.create({ accounts });
      const text = await response.clone().text();
      const problem = await expectProblem(response, 400);
      expect(problem.errors?.[0]?.path, JSON.stringify(accounts)).toBe(path);
      expect(text).not.toContain(SECRET);
    }
    expect(seen).toEqual([]);
  });

  it("a launch that is refused for another reason leaves no credential behind", async () => {
    const org = await organization();
    expect((await org.create({ accounts: [A], confirm: "I do" })).status).toBe(400);
    expect(held.size).toBe(0);
    expect((await org.create()).status).toBe(202);
    await expectProblem(await org.create({ accounts: [A] }), 409);
    expect(held.size).toBe(0);
  });

  it("the report of an ended one holds the limits for its accounts", async () => {
    const org = await organization();
    const { campaign } = CampaignResponseSchema.parse(await (await org.create({ accounts: [A, B] })).json());
    const coverage: CampaignCoverage = {
      found: { listed: 0, description: 3, link: 1, script: 0, seed: 0 },
      tested: 4,
      sign_in: 3,
      missing: 0,
      unreadable: 0,
      untested: { budget: 0, excluded: 0, guarded: 0, no_answer: 0, unknown_id: 0 },
      writes: 2,
      accounts: {
        given: 2,
        asked: 3,
        opened: 3,
        refused: 0,
        failed: 0,
        compared: 1,
        uncompared: 0,
        unproven: 0,
        unnamed: 0,
        not_accepted: [],
        expired: [],
      },
    };
    await api.db.tx({ organizationId: org.id }, async (q) => {
      await claimCampaign(q, campaign.id, NOW, "203.0.113.10");
      const checks = { ran: 4, reported: 0, inconclusive: 0, skipped: 16 };
      await endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks, coverage, at: NOW });
    });
    const { report } = CampaignReportResponseSchema.parse(await org.get(`/v1/campaigns/${campaign.id}/report`));
    expect(report.notice).toBe(CAMPAIGN_SCANNER_ACCOUNTS_NOTICE);
    expect(report.summary).toContain("3 answered account A");
    expect(report.limits).toEqual(scanReportLimits(2));
  });
});
