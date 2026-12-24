import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_SCAN_LIMITS,
  type CampaignCoverage,
  type CampaignFindingClass,
  CampaignSchema,
  modelEngineTag,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Queryable } from "../src/db/db.ts";
import {
  campaignEndpoints,
  claimCampaign,
  confirmModelFinding,
  endCampaign,
  findCampaign,
  insertCampaign,
  insertCampaignRequest,
  listCampaignFindings,
  listCampaignRequests,
  type NewCampaign,
  reportModelFinding,
  settleCampaignRequest,
} from "../src/stores/campaigns.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 52, migration 0076 as the request role (`ar_app`): what is stored of a scanner Campaign, and what the database
// itself refuses.

const T = Date.parse("2026-12-24T10:00:00.000Z");
const evidence = {
  method: "GET" as const,
  target: "/v1/orders/1",
  status: 200,
  headers: { "content-type": "application/json" },
  excerpt: "",
  truncated: false,
  location: null,
};
const coverage: CampaignCoverage = {
  found: { listed: 1, description: 2, link: 0, script: 1, seed: 1 },
  tested: 4,
  sign_in: 1,
  missing: 0,
  unreadable: 0,
  untested: { budget: 0, excluded: 1, guarded: 0, no_answer: 0, unknown_id: 0 },
  writes: 3,
};

describe("migration 0076: a scanner Campaign", () => {
  let api: TestApi;
  let org: string;
  const scope = <R>(fn: (q: Queryable) => Promise<R>) => api.db.tx({ organizationId: org }, fn);
  const sqlState = async (work: Promise<unknown>): Promise<string | undefined> => {
    try {
      await work;
      return undefined;
    } catch (error) {
      return String((error as { code?: unknown }).code);
    }
  };
  const create = (over: Partial<NewCampaign> = {}) =>
    scope((q) =>
      insertCampaign(q, {
        organizationId: org,
        id: newId("cmp"),
        targetId: "tgt_0123456789abcdef01234567",
        host: "shop.acme-shop.io",
        roeId: "roe_0123456789abcdef01234567",
        roeSha256: "b".repeat(64),
        intensity: "safe-active",
        engine: SCANNER_ENGINE,
        createdBy: "key_0123456789abcdef01234567",
        createdAt: new Date(T),
        ...over,
      }),
    );
  const send = async (id: string, seq: number, source: "listed" | "description" | "script") => {
    const row = { seq, method: "GET", target: "/v1/orders/1", asked: null, reason: null, failure: null } as const;
    await scope((q) =>
      insertCampaignRequest(
        q,
        org,
        id,
        { ...row, outcome: "sending", status: null, bytes: 0, ms: 0, source },
        new Date(T),
      ),
    );
    await scope((q) => settleCampaignRequest(q, id, { ...row, outcome: "sent", status: 200, bytes: 9, ms: 1 }));
  };
  const report = (id: string, name: CampaignFindingClass, path: string) =>
    scope((q) =>
      reportModelFinding(q, org, id, {
        class: name,
        seq: 1,
        path,
        path_source: "description",
        evidence,
        at: new Date(T),
      }),
    );
  const end = (id: string, over: { coverage?: CampaignCoverage } = {}) =>
    scope((q) =>
      endCampaign(q, id, {
        reason: "checks_complete",
        started: true,
        checks: { ran: 10, reported: 1, skipped: 7, inconclusive: 0 },
        at: new Date(T + 1000),
        ...over,
      }),
    );

  beforeAll(async () => {
    api = await makeTestApi();
    org = (await createOrganization(api, "A")).organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  it("keeps the listed endpoints, the sources of its requests, its Findings and what was covered", async () => {
    const endpoints = [{ path: "/v1/orders/1" }, { path: "/v1/orders", query: [{ name: "page", value: "2" }] }];
    const campaign = await create({ endpoints });
    expect(campaign).toMatchObject({ endpoints_listed: 2, engine: SCANNER_ENGINE });
    expect(campaign).not.toHaveProperty("coverage");
    expect(await scope((q) => campaignEndpoints(q, campaign.id))).toEqual(endpoints);
    // The list is written once.
    expect(await sqlState(scope((q) => q.query("UPDATE campaigns SET endpoints = NULL")))).toBe("42501");
    await send(campaign.id, 1, "listed");
    await scope((q) => claimCampaign(q, campaign.id, new Date(T), "203.0.113.10"));
    await send(campaign.id, 2, "description");
    await send(campaign.id, 3, "script");
    expect((await scope((q) => listCampaignRequests(q, campaign.id))).map((row) => row.source)).toEqual([
      "listed",
      "description",
      "script",
    ]);
    expect(await report(campaign.id, "records_enumerable", "/v1/orders/1")).toBe("unverified");
    expect(
      await scope((q) => confirmModelFinding(q, campaign.id, "records_enumerable", "/v1/orders/1", new Date(T + 5))),
    ).toBe(true);
    const entry = CAMPAIGN_FINDING_TABLE.records_enumerable;
    expect(await scope((q) => listCampaignFindings(q, campaign.id))).toMatchObject([
      {
        class: "records_enumerable",
        check_id: "SC-02",
        title: entry.title,
        description: entry.description,
        state: "confirmed",
        path_source: "description",
      },
    ]);
    expect(await end(campaign.id, { coverage })).toBe(true);
    const stored = await scope((q) => findCampaign(q, campaign.id));
    expect(stored).toMatchObject({ status: "completed", coverage });
    expect(CampaignSchema.parse(stored)).toEqual(stored);
  });

  it("what was covered is written with the end, never before (independent review)", async () => {
    const campaign = await create();
    const write = () =>
      sqlState(
        scope((q) =>
          q.query("UPDATE campaigns SET coverage = $1::jsonb WHERE id = $2", [JSON.stringify(coverage), campaign.id]),
        ),
      );
    expect(await write()).toBe("23514");
    await send(campaign.id, 1, "listed");
    await scope((q) => claimCampaign(q, campaign.id, new Date(T), "203.0.113.10"));
    expect(await write()).toBe("23514");
    expect(await end(campaign.id, { coverage })).toBe(true);
  });

  it("keeps fifty Findings, and no judgment of a model", async () => {
    const campaign = await create();
    expect(campaign).not.toHaveProperty("endpoints_listed");
    expect(await scope((q) => campaignEndpoints(q, campaign.id))).toEqual([]);
    await send(campaign.id, 1, "listed");
    await scope((q) => claimCampaign(q, campaign.id, new Date(T), "203.0.113.10"));
    for (let n = 0; n < CAMPAIGN_SCAN_LIMITS.findingsMax; n++)
      expect(await report(campaign.id, "unhandled_error", `/p/${n}`)).toBe("unverified");
    expect(await report(campaign.id, "unhandled_error", "/p/more")).toBeNull();
    const other = await sqlState(
      scope(async (q) => {
        await q.query("SELECT 1");
        await reportModelFinding(q, org, campaign.id, {
          class: "stack_trace",
          seq: 1,
          path: "/p/more",
          path_source: "listed",
          evidence,
          at: new Date(T),
        });
      }),
    );
    expect(other).toBeUndefined();
    await end(campaign.id);
    const next = await create();
    await send(next.id, 1, "listed");
    await scope((q) => claimCampaign(q, next.id, new Date(T), "203.0.113.10"));
    expect(await report(next.id, "stack_trace", "/x")).toBe("unverified");
    expect(await sqlState(report(next.id, "human_look", "/x"))).toBe("23514");
    await end(next.id);
  });

  it("no other engine carries a list, a coverage or a class of the scanner", async () => {
    const endpoints = [{ path: "/a" }];
    expect(await sqlState(create({ engine: STAND_IN_ENGINE, endpoints }))).toBe("23514");
    expect(await sqlState(create({ engine: modelEngineTag("claude-opus-5-5"), endpoints }))).toBe("23514");
    expect(await sqlState(create({ modelProcessing: true }))).toBe("23514");
    const model = await create({ engine: modelEngineTag("claude-opus-5-5"), modelProcessing: true });
    await send(model.id, 1, "listed");
    await scope((q) => claimCampaign(q, model.id, new Date(T), "203.0.113.10"));
    expect(await sqlState(report(model.id, "records_enumerable", "/x"))).toBe("23514");
    expect(await report(model.id, "stack_trace", "/x")).toBe("unverified");
    expect(await sqlState(end(model.id, { coverage }))).toBe("23514");
    await end(model.id);
  });
});
