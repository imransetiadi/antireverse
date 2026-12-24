import {
  CAMPAIGN_ENDPOINTS_MAX,
  CAMPAIGN_SCAN_REPORT_LIMITS,
  CAMPAIGN_SCANNER_NOTICE,
  type CampaignCoverage,
  type CampaignEngine,
  CampaignReportResponseSchema,
  CampaignResponseSchema,
  campaignAuthorisationPhrase,
  confirmationPhrase,
  ListCampaignsResponseSchema,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
  scanReportSummary,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { campaignEngineChoice } from "../src/campaign/model-engine.ts";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { Resolver } from "../src/prove/verify.ts";
import { auditEntriesAfter } from "../src/stores/audit.ts";
import { campaignEndpoints, claimCampaign, endCampaign } from "../src/stores/campaigns.ts";
import { bearer, createOrganization, expectProblem, json, makeTestApi, type TestApi, withReason } from "./helpers.ts";

// Slice 52: a scanner Campaign over the routes — the listed endpoints, what the list and the report say — with a
// runner that takes nothing. What a running one does is the subject of campaign-scan-host.test.ts and of
// tests/e2e/campaign-scanner.http.test.ts.

const NOW = new Date("2026-11-16T10:00:00.000Z");
const HOST = "shop.acme-shop.io";

describe("which engine new Campaigns get (D-382)", () => {
  it("the scanner without a setting; the scripted engine and the AI engine only by name; nothing else starts", () => {
    expect(campaignEngineChoice(undefined)).toBe("scanner");
    expect(campaignEngineChoice("")).toBe("scanner");
    for (const name of ["scanner", "stand-in", "model"]) expect(campaignEngineChoice(name)).toBe(name);
    for (const other of ["Scanner", "standin", "scanner ", "none", "1"])
      expect(() => campaignEngineChoice(other), other).toThrow(
        /^AR_PROVE_ENGINE must be scanner, stand-in or model\.$/,
      );
  });
});

describe.each([{ engine: SCANNER_ENGINE }, { engine: STAND_IN_ENGINE }])(
  "Campaign routes with the $engine.name",
  ({ engine }: { engine: CampaignEngine }) => {
    let api: TestApi;
    const txt = new Map<string, string[][]>();
    const resolver: Resolver = {
      async txt(name) {
        return txt.get(name) ?? [];
      },
      async addresses() {
        throw new Error("not used");
      },
    };
    const service: CampaignService & { enabled: boolean } = {
      enabled: true,
      creates: engine,
      wake: () => {},
      abort: async () => {},
      isActive: () => false,
      cut: async () => {},
      operatorStop: async () => 0,
      activeCount: async () => 0,
    };
    let n = 0;

    beforeAll(async () => {
      const fetcher = async () => ({ ok: false as const, reason: "status" as const });
      api = await makeTestApi({ now: () => NOW, prove: { resolver, fetcher }, campaigns: service });
    });
    afterAll(async () => {
      await api.close();
    });

    async function organization() {
      const created = await createOrganization(api, `Org ${++n}`);
      const headers = { ...bearer(created.admin_key.key), ...withReason() };
      const post = (path: string, body: unknown) => api.app.request(path, json(body, headers));
      const added = TargetResponseSchema.parse(await (await post("/v1/targets", { host: HOST })).json());
      txt.set(added.verification.dns_name, [[added.verification.dns_value]]);
      await post(`/v1/targets/${added.target.id}/verify`, {});
      const signed = await post("/v1/rules-of-engagement", {
        scope: [added.target.id],
        exclusions: [],
        intensity: "safe-active",
        window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" },
        contacts: ["security@acme.test"],
        confirm: confirmationPhrase("safe-active"),
      });
      expect(signed.status).toBe(201);
      const id = created.organization.id;
      return {
        id,
        create: (over: Record<string, unknown> = {}) =>
          post("/v1/campaigns", {
            target_id: added.target.id,
            intensity: "safe-active",
            confirm: campaignAuthorisationPhrase(HOST),
            staging: true,
            ...over,
          }),
        get: async (path: string) => (await api.app.request(path, { headers })).json(),
        entries: () => api.db.tx({ organizationId: id }, (q) => auditEntriesAfter(q, 0, 1000)),
      };
    }
    const endpoints = [
      { path: "/v1/orders/1", secured: true },
      { path: "/v1/search", query: [{ name: "q" }, { name: "page", value: "2" }] },
    ];

    if (engine.name === "stand-in") {
      it("a list of endpoints is refused: this engine would not look at it", async () => {
        const org = await organization();
        const problem = await expectProblem(await org.create({ endpoints }), 400);
        expect(problem.errors?.map((error) => error.path)).toEqual(["endpoints"]);
        // An empty list asks for nothing.
        const made = await org.create({ endpoints: [] });
        expect(made.status).toBe(202);
        expect(CampaignResponseSchema.parse(await made.json()).campaign).not.toHaveProperty("endpoints_listed");
        expect(ListCampaignsResponseSchema.parse(await org.get("/v1/campaigns"))).not.toHaveProperty("engine");
      });
      return;
    }

    it("a new Campaign carries the scanner's tag, its notice and the number of listed endpoints; the list is kept", async () => {
      const org = await organization();
      const made = await org.create({ endpoints });
      expect(made.status).toBe(202);
      const { campaign } = CampaignResponseSchema.parse(await made.json());
      expect(campaign).toMatchObject({
        status: "queued",
        engine: SCANNER_ENGINE,
        notice: CAMPAIGN_SCANNER_NOTICE,
        endpoints_listed: 2,
      });
      expect(campaign).not.toHaveProperty("coverage");
      expect(await api.db.tx({ organizationId: org.id }, (q) => campaignEndpoints(q, campaign.id))).toEqual(endpoints);
      // The audit trail has the number, not the addresses.
      const entry = (await org.entries()).at(-1);
      expect(entry?.summary).toContain("The creator listed 2 endpoints to test.");
      expect(entry?.summary).not.toContain("/v1/orders");
      // The service says which engine a new Campaign would run with, and names no provider: nothing goes to one.
      const list = ListCampaignsResponseSchema.parse(await org.get("/v1/campaigns"));
      expect(list).toMatchObject({ engine: SCANNER_ENGINE, notice: CAMPAIGN_SCANNER_NOTICE });
      expect(list).not.toHaveProperty("provider");
    });

    it("without a list the Campaign is created as before", async () => {
      const org = await organization();
      const { campaign } = CampaignResponseSchema.parse(await (await org.create()).json());
      expect(campaign.engine).toEqual(SCANNER_ENGINE);
      expect(campaign).not.toHaveProperty("endpoints_listed");
      expect((await org.entries()).at(-1)?.summary).not.toContain("listed");
    });

    it("refuses an entry that is no plain path, a method, a header, and more than 200 entries; nothing is created", async () => {
      const org = await organization();
      for (const bad of [
        [{ path: "https://elsewhere.example/" }],
        [{ path: "/a/../b" }],
        [{ path: "/a?b=c" }],
        [{ path: "/a", method: "DELETE" }],
        [{ path: "/a", headers: { authorization: "x" } }],
        Array.from({ length: CAMPAIGN_ENDPOINTS_MAX + 1 }, (_, index) => ({ path: `/${index}` })),
        "/v1/orders",
      ]) {
        const problem = await expectProblem(await org.create({ endpoints: bad }), 400);
        expect(problem.errors?.[0]?.path, JSON.stringify(bad).slice(0, 60)).toMatch(/^endpoints/);
      }
      expect(ListCampaignsResponseSchema.parse(await org.get("/v1/campaigns")).campaigns).toEqual([]);
    });

    it("the report of an ended one says what was covered and holds the scanner's limits", async () => {
      const org = await organization();
      const { campaign } = CampaignResponseSchema.parse(await (await org.create()).json());
      const coverage: CampaignCoverage = {
        found: { listed: 0, description: 3, link: 1, script: 0, seed: 0 },
        tested: 3,
        sign_in: 1,
        missing: 0,
        unreadable: 0,
        untested: { budget: 1, excluded: 0, guarded: 0, no_answer: 0, unknown_id: 0 },
        writes: 2,
      };
      await api.db.tx({ organizationId: org.id }, async (q) => {
        await claimCampaign(q, campaign.id, NOW, "203.0.113.10");
        const checks = { ran: 4, reported: 0, inconclusive: 0, skipped: 13 };
        await endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks, coverage, at: NOW });
      });
      const { report } = CampaignReportResponseSchema.parse(await org.get(`/v1/campaigns/${campaign.id}/report`));
      expect(report).toMatchObject({ engine: SCANNER_ENGINE, notice: CAMPAIGN_SCANNER_NOTICE, findings: [] });
      expect(report.campaign.coverage).toEqual(coverage);
      expect(report.summary).toBe(scanReportSummary({ coverage, findings: 0, sent: 0 }));
      expect(report.limits).toEqual([...CAMPAIGN_SCAN_REPORT_LIMITS]);
      expect(report).not.toHaveProperty("model");
    });
  },
);
