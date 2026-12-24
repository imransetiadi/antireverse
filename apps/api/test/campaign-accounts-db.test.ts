import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_LIMITS,
  CAMPAIGN_SCANNER_ACCOUNTS_NOTICE,
  type CampaignAccountUse,
  type CampaignCoverage,
  CampaignSchema,
  modelEngineTag,
  SCAN_ACCOUNT_CLASSES,
  SCANNER_ENGINE,
  STAND_IN_ENGINE,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Queryable } from "../src/db/db.ts";
import {
  claimCampaign,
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

// Slice 55, migration 0077 as the request role (`ar_app`): what is stored of a Campaign with test accounts — names,
// never a credential — and what the database itself refuses.

const T = Date.parse("2026-12-24T10:00:00.000Z");
const accounts = [
  { name: "A" as const, header: "authorization" },
  { name: "B" as const, header: "x-api-key" },
];

describe("migration 0077: a Campaign with test accounts", () => {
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
  const end = (id: string, coverage?: CampaignCoverage) =>
    scope((q) =>
      endCampaign(q, id, {
        reason: "owner_stop",
        started: coverage !== undefined,
        checks: coverage === undefined ? null : { ran: 1, reported: 0, skipped: 19, inconclusive: 0 },
        at: new Date(T + 1000),
        ...(coverage === undefined ? {} : { coverage }),
      }),
    );
  const send = async (id: string, seq: number, account?: CampaignAccountUse) => {
    const row = { seq, method: "GET", target: "/v1/orders/1", asked: null, reason: null, failure: null } as const;
    const sending = { ...row, outcome: "sending", status: null, bytes: 0, ms: 0, source: "listed" } as const;
    await scope((q) =>
      insertCampaignRequest(q, org, id, account === undefined ? sending : { ...sending, account }, new Date(T)),
    );
    await scope((q) => settleCampaignRequest(q, id, { ...row, outcome: "sent", status: 200, bytes: 9, ms: 1 }));
  };

  beforeAll(async () => {
    api = await makeTestApi();
    org = (await createOrganization(api, "A")).organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  it("keeps the name and the header of each account, and as whom each request went out", async () => {
    const campaign = await create({ accounts });
    expect(campaign).toMatchObject({ accounts, notice: CAMPAIGN_SCANNER_ACCOUNTS_NOTICE });
    await send(campaign.id, 1);
    await scope((q) => claimCampaign(q, campaign.id, new Date(T), "203.0.113.10"));
    await send(campaign.id, 2, "A");
    await send(campaign.id, 3, "B");
    await send(campaign.id, 4, "changed");
    await send(campaign.id, 5, "A");
    await send(campaign.id, 6, "unsigned");
    await send(campaign.id, 7, "known_secret");
    await send(campaign.id, 8, "unsigned_mixed");
    await send(campaign.id, 9, "signature_removed");
    const rows = await scope((q) => listCampaignRequests(q, campaign.id));
    expect(rows.map((row) => row.account)).toEqual([
      undefined,
      "A",
      "B",
      "changed",
      "A",
      "unsigned",
      "known_secret",
      "unsigned_mixed",
      "signature_removed",
    ]);
    for (const [index, name] of SCAN_ACCOUNT_CLASSES.entries())
      await scope((q) =>
        reportModelFinding(q, org, campaign.id, {
          class: name,
          seq: index + 2,
          path: "/v1/orders/1",
          path_source: "listed",
          evidence: {
            method: "GET",
            target: "/v1/orders/1",
            status: 200,
            headers: {},
            excerpt: "",
            truncated: false,
            location: null,
            account: (["B", "changed", "A", "A", "unsigned", "known_secret"] as const)[index],
          },
          at: new Date(T),
        }),
      );
    const findings = await scope((q) => listCampaignFindings(q, campaign.id));
    expect(findings.map((finding) => [finding.check_id, finding.evidence.account]).sort()).toEqual([
      ["SC-11", "B"],
      ["SC-12", "changed"],
      ["SC-13", "A"],
      ["SC-17", "A"],
      ["SC-23", "unsigned"],
      ["SC-24", "known_secret"],
    ]);
    const coverage: CampaignCoverage = {
      found: { listed: 1, description: 0, link: 0, script: 0, seed: 0 },
      tested: 1,
      sign_in: 1,
      missing: 0,
      unreadable: 0,
      untested: { budget: 0, excluded: 0, guarded: 0, no_answer: 0, unknown_id: 0 },
      writes: 0,
      accounts: {
        given: 2,
        asked: 1,
        opened: 1,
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
    expect(await end(campaign.id, coverage)).toBe(true);
    const stored = await scope((q) => findCampaign(q, campaign.id));
    expect(stored).toMatchObject({ accounts, coverage });
    expect(CampaignSchema.parse(stored)).toEqual(stored);
  });

  it("without accounts a Campaign says nothing of them", async () => {
    const campaign = await create();
    expect(campaign).not.toHaveProperty("accounts");
    await end(campaign.id);
  });

  it("refuses anything beside a name and a header, a third account, and accounts of another engine", async () => {
    for (const bad of [
      [{ name: "A", header: "authorization", value: "Bearer made-up" }],
      [
        { name: "A", header: "authorization" },
        { name: "B", header: "cookie" },
        { name: "B", header: "cookie" },
      ],
      [{ name: "C", header: "authorization" }],
      [
        { name: "A", header: "authorization" },
        { name: "A", header: "cookie" },
      ],
      [
        { name: "B", header: "authorization" },
        { name: "A", header: "cookie" },
      ],
      [{ name: "B", header: "authorization" }],
      [{ name: "A", header: "host" }],
      [{ name: "A", header: "key-00aa11bb22cc33dd" }],
      [{ name: "A", header: "Bearer made-up token" }],
      [{ name: "A" }],
      ["Bearer made-up"],
      { name: "A", header: "authorization" },
      [],
    ])
      expect(await sqlState(create({ accounts: bad as never })), JSON.stringify(bad)).toBe("23514");
    for (const engine of [STAND_IN_ENGINE, modelEngineTag("claude-opus-5-5")])
      expect(await sqlState(create({ accounts, engine }))).toBe("23514");
  });

  it("the accounts are written once, and a request's too; a refused one has none", async () => {
    const campaign = await create({ accounts });
    expect(await sqlState(scope((q) => q.query("UPDATE campaigns SET accounts = NULL")))).toBe("42501");
    await send(campaign.id, 1, "A");
    expect(await sqlState(scope((q) => q.query("UPDATE campaign_requests SET account = 'B'")))).toBe("42501");
    const refused = scope((q) =>
      q.query(
        `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, outcome, reason, asked_chars, account)
         VALUES ($1, $2, 2, now(), 'refused', 'outside_window', 0, 'A')`,
        [org, campaign.id],
      ),
    );
    expect(await sqlState(refused)).toBe("23514");
    await end(campaign.id);
  });

  it("the log takes as many rows as the protocol says, and a Finding names any of them", async () => {
    const campaign = await create({ accounts });
    // The rows before the last ones, written at once: the history trigger wants them in order.
    await scope((q) =>
      q.query(
        `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, method, target, outcome, status, source)
         SELECT $1, $2, n, now(), 'GET', '/', 'sent', 200, 'seed' FROM generate_series(1, $3::int) n ORDER BY n`,
        [org, campaign.id, CAMPAIGN_LIMITS.storedRequestsMax - 1],
      ),
    );
    await send(campaign.id, CAMPAIGN_LIMITS.storedRequestsMax, "A");
    expect(await sqlState(send(campaign.id, CAMPAIGN_LIMITS.storedRequestsMax + 1, "A"))).toBe("23514");
    expect(await scope((q) => listCampaignRequests(q, campaign.id))).toHaveLength(CAMPAIGN_LIMITS.storedRequestsMax);
    await scope((q) =>
      reportModelFinding(q, org, campaign.id, {
        class: "secret_field_signed_in",
        seq: CAMPAIGN_LIMITS.storedRequestsMax,
        path: "/v1/orders/1",
        path_source: "listed",
        evidence: {
          method: "GET",
          target: "/v1/orders/1",
          status: 200,
          headers: {},
          excerpt: "",
          truncated: false,
          location: null,
          account: "A",
        },
        at: new Date(T),
      }),
    );
    expect(await scope((q) => listCampaignFindings(q, campaign.id))).toHaveLength(1);
    await end(campaign.id);
  });

  it("the database knows the classes that need an account by the protocol's words", async () => {
    const { rows } = await scope((q) =>
      q.query<{ class: string }>("SELECT * FROM campaign_finding_classes() WHERE class = ANY($1)", [
        SCAN_ACCOUNT_CLASSES,
      ]),
    );
    expect(rows).toEqual(
      SCAN_ACCOUNT_CLASSES.map((name) => {
        const { id, kind, severity, title, description } = CAMPAIGN_FINDING_TABLE[name];
        return { class: name, check_id: id, kind, severity, title, description };
      }),
    );
  });
});
