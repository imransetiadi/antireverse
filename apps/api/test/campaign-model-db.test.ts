import {
  CAMPAIGN_FINDING_TABLE,
  CAMPAIGN_MODEL_LIMITS,
  MODEL_FINDING_TABLE,
  modelEngineTag,
  STAND_IN_ENGINE,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { GateRecord } from "../src/campaign/gate.ts";
import type { Queryable } from "../src/db/db.ts";
import {
  claimCampaign,
  confirmModelFinding,
  countCampaignRequestSenders,
  endCampaign,
  findCampaign,
  insertCampaign,
  insertCampaignRequest,
  listCampaignFindings,
  listCampaignRequests,
  reportModelFinding,
  settleCampaignRequest,
} from "../src/stores/campaigns.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 15b, step B, migration 0045 as the request role (`ar_app`): what is stored of a model Campaign, and what the
// database itself refuses — a Finding of a request that was not sent, body text on a judgment Finding, an eleventh
// Finding, a class that is not one.

const T = Date.parse("2026-12-02T10:00:00.000Z");
const KEY = "key_0123456789abcdef01234567";
const evidence = {
  method: "GET" as const,
  target: "/api/orders/1001",
  status: 200,
  headers: { "content-type": "application/json" },
  excerpt: "",
  truncated: false,
  location: null,
};
/** What a judgment Finding keeps: no body text, the media type, a size bucket. */
const judged = { ...evidence, size_bucket: 1024 };
const kindOf = (name: keyof typeof MODEL_FINDING_TABLE) => MODEL_FINDING_TABLE[name].kind;

describe("migration 0045: a model Campaign's Findings, request sources and consent", () => {
  let api: TestApi;
  let org: string;
  let other: string;
  const scope = <R>(organizationId: string, fn: (q: Queryable) => Promise<R>) => api.db.tx({ organizationId }, fn);
  const sqlState = async (work: Promise<unknown>): Promise<string | undefined> => {
    try {
      await work;
      return undefined;
    } catch (error) {
      return String((error as { code?: unknown }).code);
    }
  };
  const row = (seq: number, over: Partial<GateRecord> = {}): GateRecord => ({
    seq,
    method: "GET",
    target: "/api/orders/1001",
    asked: null,
    outcome: "sending",
    reason: null,
    status: null,
    failure: null,
    bytes: 0,
    ms: 0,
    ...over,
  });
  /** A running Campaign of `organizationId` with `sent` sent requests (1 is the ownership check). */
  async function running(organizationId: string, options: { model?: boolean; sent?: number; consent?: boolean } = {}) {
    const model = options.model ?? true;
    const campaign = await scope(organizationId, (q) =>
      insertCampaign(q, {
        organizationId,
        id: newId("cmp"),
        targetId: "tgt_0123456789abcdef01234567",
        host: "shop.acme-shop.io",
        roeId: "roe_0123456789abcdef01234567",
        roeSha256: "b".repeat(64),
        intensity: "safe-active",
        engine: model ? modelEngineTag("claude-opus-5-5") : STAND_IN_ENGINE,
        createdBy: KEY,
        createdAt: new Date(T),
        ...(options.consent === false || !model ? {} : { modelProcessing: true }),
      }),
    );
    for (let seq = 1; seq <= (options.sent ?? 3); seq++) {
      const source = seq === 1 ? ("ownership" as const) : ("literal" as const);
      await scope(organizationId, (q) =>
        insertCampaignRequest(
          q,
          organizationId,
          campaign.id,
          { ...row(seq), ...(model ? { source } : {}) },
          new Date(T),
        ),
      );
      await scope(organizationId, (q) =>
        settleCampaignRequest(q, campaign.id, row(seq, { outcome: "sent", status: 200, bytes: 120, ms: 5 })),
      );
      if (seq === 1) await scope(organizationId, (q) => claimCampaign(q, campaign.id, new Date(T), "203.0.113.10"));
    }
    return campaign;
  }
  const report = (
    organizationId: string,
    campaignId: string,
    name: keyof typeof MODEL_FINDING_TABLE,
    seq: number,
    path = "/api/orders/1001",
    proof: Record<string, unknown> = kindOf(name) === "ai-judged" ? judged : evidence,
    pathSource: "link" | "seed" | "literal" = "literal",
  ) =>
    scope(organizationId, (q) =>
      reportModelFinding(q, organizationId, campaignId, {
        class: name,
        seq,
        path,
        path_source: pathSource,
        evidence: proof as typeof evidence,
        at: new Date(T),
      }),
    );

  beforeAll(async () => {
    api = await makeTestApi();
    org = (await createOrganization(api, "A")).organization.id;
    other = (await createOrganization(api, "B")).organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  it("a Campaign keeps the consent it was created with and the turns it used; a stand-in has neither", async () => {
    const campaign = await running(org);
    expect(campaign).toMatchObject({ model_processing: true, engine: { name: "model", model: "claude-opus-5-5" } });
    expect(campaign).not.toHaveProperty("model_turns");
    await scope(org, (q) =>
      endCampaign(q, campaign.id, {
        reason: "agent_done",
        started: true,
        checks: null,
        at: new Date(T + 1000),
        modelTurns: 7,
      }),
    );
    expect(await scope(org, (q) => findCampaign(q, campaign.id))).toMatchObject({
      status: "completed",
      model_turns: 7,
      model_processing: true,
    });
    const standIn = await running(other, { model: false });
    expect(standIn).not.toHaveProperty("model_processing");
    // A stand-in Campaign cannot carry the consent, and the consent cannot be changed afterwards.
    expect(
      await sqlState(
        scope(other, (q) => q.query("UPDATE campaigns SET model_processing = true WHERE id = $1", [standIn.id])),
      ),
    ).toBe("42501");
    expect(
      await sqlState(
        scope(other, (q) =>
          insertCampaign(q, {
            organizationId: other,
            id: newId("cmp"),
            targetId: "tgt_0123456789abcdef01234567",
            host: "h.example",
            roeId: "roe_0123456789abcdef01234567",
            roeSha256: "b".repeat(64),
            intensity: "passive",
            engine: STAND_IN_ENGINE,
            createdBy: KEY,
            createdAt: new Date(T - 86_400_000 * 2),
            modelProcessing: true,
          }),
        ),
      ),
    ).toBe("23514");
    await scope(other, (q) =>
      endCampaign(q, standIn.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
  });

  it("a request row says where it came from; a stand-in's rows say nothing", async () => {
    const campaign = await running(org, { sent: 2 });
    await scope(org, (q) => insertCampaignRequest(q, org, campaign.id, { ...row(3), source: "repeat" }, new Date(T)));
    const rows = await scope(org, (q) => listCampaignRequests(q, campaign.id));
    expect(rows.map((entry) => entry.source)).toEqual(["ownership", "literal", "repeat"]);
    expect(
      await sqlState(
        scope(org, (q) =>
          q.query("UPDATE campaign_requests SET source = 'model' WHERE campaign_id = $1", [campaign.id]),
        ),
      ),
    ).toBe("42501");
    expect(
      await sqlState(
        scope(org, (q) =>
          insertCampaignRequest(q, org, campaign.id, { ...row(4), source: "model" as never }, new Date(T)),
        ),
      ),
    ).toBe("23514");
    await scope(org, (q) =>
      endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
  });

  it("a Finding's title, description and severity are the class table's, whatever is reported; it is unverified until confirmed", async () => {
    const campaign = await running(org);
    expect(await report(org, campaign.id, "sensitive_data_unauthenticated", 2)).toBe("unverified");
    const [stored] = await scope(org, (q) => listCampaignFindings(q, campaign.id));
    const entry = MODEL_FINDING_TABLE.sensitive_data_unauthenticated;
    expect(stored).toMatchObject({
      check_id: entry.id,
      class: "sensitive_data_unauthenticated",
      kind: "ai-judged",
      title: entry.title,
      description: entry.description,
      severity: entry.severity,
      state: "unverified",
      request_seq: 2,
      path: "/api/orders/1001",
    });
    // The same class for the same request again: one Finding, not a confirmation.
    expect(await report(org, campaign.id, "sensitive_data_unauthenticated", 2)).toBeNull();
    expect((await scope(org, (q) => listCampaignFindings(q, campaign.id)))[0]?.state).toBe("unverified");
    expect(
      await scope(org, (q) =>
        confirmModelFinding(q, campaign.id, "sensitive_data_unauthenticated", "/api/orders/1001", new Date(T + 5)),
      ),
    ).toBe(true);
    // A judgment whose response repeated is `repeated`, never `confirmed` (D-176).
    expect((await scope(org, (q) => listCampaignFindings(q, campaign.id)))[0]?.state).toBe("repeated");
    expect(await report(org, campaign.id, "stack_trace", 2)).toBe("unverified");
    expect(
      await scope(org, (q) => confirmModelFinding(q, campaign.id, "stack_trace", "/api/orders/1001", new Date(T + 6))),
    ).toBe(true);
    expect(
      (await scope(org, (q) => listCampaignFindings(q, campaign.id))).map((finding) => [finding.class, finding.state]),
    ).toEqual([
      ["stack_trace", "confirmed"],
      ["sensitive_data_unauthenticated", "repeated"],
    ]);
    await scope(org, (q) =>
      endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
  });

  it("the database refuses a Finding of a request that was not sent, of another Campaign's request, with body text on a judgment class, or with a class that is not one", async () => {
    const campaign = await running(org, { sent: 2 });
    const foreign = await running(other, { sent: 5 });
    // Request 5 exists in the other Organization's Campaign only.
    expect(await sqlState(report(org, campaign.id, "human_look", 5))).toBe("23514");
    // A refused row is not a sent request.
    await scope(org, (q) =>
      insertCampaignRequest(
        q,
        org,
        campaign.id,
        row(3, { outcome: "refused", reason: "not_a_link", target: null, asked: 0 }),
        new Date(T),
      ),
    );
    expect(await sqlState(report(org, campaign.id, "human_look", 3))).toBe("23514");
    // A judgment Finding stores no body text, whoever writes it.
    expect(
      await sqlState(
        report(org, campaign.id, "human_look", 2, "/api/orders/1001", { ...judged, excerpt: "customer: Jane" }),
      ),
    ).toBe("23514");
    // A verified one may hold its window.
    expect(
      await report(org, campaign.id, "stack_trace", 2, "/api/orders/1001", {
        ...evidence,
        excerpt: "at loadOrder (/srv/orders.js:42:11)",
      }),
    ).toBe("unverified");
    const insert = (name: string, kind: string) =>
      scope(org, (q) =>
        q.query(
          `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence, first_seen_at, last_seen_at, class, kind, description, request_seq)
           VALUES ($1, $2, 'MF-12', '/x', 't', 'low', 'unverified', $3::jsonb, now(), now(), $4, $5, 'd', 2)`,
          [org, campaign.id, JSON.stringify(judged), name, kind],
        ),
      );
    expect(await sqlState(insert("Made Up!", "ai-judged"))).toBe("23514");
    expect(await sqlState(insert("human_look", "model-verified"))).toBe("23514");
    await scope(org, (q) =>
      endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
    await scope(other, (q) =>
      endCampaign(q, foreign.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
  });

  it("the eleventh Finding is refused", async () => {
    const campaign = await running(org, { sent: 13 });
    for (let seq = 2; seq <= 11; seq++)
      expect(await report(org, campaign.id, "human_look", seq, `/p/${seq}`)).toBe("unverified");
    expect(await report(org, campaign.id, "human_look", 12, "/p/12")).toBeNull();
    expect(await scope(org, (q) => listCampaignFindings(q, campaign.id))).toHaveLength(
      CAMPAIGN_MODEL_LIMITS.findingsMax,
    );
    await scope(org, (q) =>
      endCampaign(q, campaign.id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
    );
  });
  describe("migration 0046 (step B review): the class table, closed evidence, states and where a path came from", () => {
    const end = (organizationId: string, id: string) =>
      scope(organizationId, (q) =>
        endCampaign(q, id, { reason: "owner_stop", started: true, checks: null, at: new Date(T + 1000) }),
      );
    /** A raw row, as anything with the request role's rights could write it. */
    const raw = (campaignId: string, over: Record<string, unknown> = {}) => {
      const entry = MODEL_FINDING_TABLE.human_look;
      const v = {
        check_id: entry.id,
        path: "/x",
        title: entry.title,
        severity: entry.severity,
        state: "unverified",
        evidence: judged,
        class: "human_look",
        kind: entry.kind,
        description: entry.description,
        request_seq: 2,
        path_source: "literal",
        ...over,
      };
      return scope(org, (q) =>
        q.query(
          `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence,
             first_seen_at, last_seen_at, class, kind, description, request_seq, path_source)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, now(), now(), $9, $10, $11, $12, $13)`,
          [
            org,
            campaignId,
            v.check_id,
            v.path,
            v.title,
            v.severity,
            v.state,
            JSON.stringify(v.evidence),
            v.class,
            v.kind,
            v.description,
            v.request_seq,
            v.path_source,
          ],
        ),
      );
    };

    it("the database's class table is the protocol's, word for word", async () => {
      const { rows } = await scope(org, (q) =>
        q.query<{
          class: string;
          check_id: string;
          kind: string;
          severity: string;
          title: string;
          description: string;
        }>(
          "SELECT class, check_id, kind, severity, title, description FROM campaign_finding_classes() ORDER BY check_id",
        ),
      );
      expect(rows).toEqual(
        // The AI engine's twelve, the scanner's ten (slice 52), three with test accounts (slice 55), and four more
        // (slice 57).
        Object.entries(CAMPAIGN_FINDING_TABLE)
          .map(([name, entry]) => ({
            class: name,
            check_id: entry.id,
            kind: entry.kind,
            severity: entry.severity,
            title: entry.title,
            description: entry.description,
          }))
          .sort((a, b) => a.check_id.localeCompare(b.check_id)),
      );
      expect(rows).toHaveLength(33);
      // The request role reads it and cannot change it: it is a function of the database owner's.
      expect(
        await sqlState(
          scope(org, (q) =>
            q.query(
              `CREATE OR REPLACE FUNCTION campaign_finding_classes()
               RETURNS TABLE (class text, check_id text, kind text, severity text, title text, description text)
               LANGUAGE sql IMMUTABLE AS $$ VALUES ('made_up', 'MF-13', 'ai-judged', 'high', 'Made up', 'Made up.') $$`,
            ),
          ),
        ),
      ).toBe("42501");
    });

    it("refuses a class that is well formed and not one of the twelve, and any word that is not its class's", async () => {
      const campaign = await running(org);
      expect(await sqlState(raw(campaign.id))).toBeUndefined();
      const fresh = (over: Record<string, unknown>) => raw(campaign.id, { path: "/y", ...over });
      // Well formed, by 0045's own pattern — and not a class.
      expect(await sqlState(fresh({ class: "made_up_class" }))).toBe("23514");
      expect(await sqlState(fresh({ check_id: "MF-13" }))).toBe("23514");
      expect(await sqlState(fresh({ check_id: MODEL_FINDING_TABLE.stack_trace.id }))).toBe("23514");
      expect(await sqlState(fresh({ kind: "host-verified" }))).toBe("23514");
      expect(await sqlState(fresh({ title: "Remote code execution" }))).toBe("23514");
      expect(await sqlState(fresh({ description: "The model says: all customer data is exposed." }))).toBe("23514");
      expect(await sqlState(fresh({ severity: "high" }))).toBe("23514");
      expect(await scope(org, (q) => listCampaignFindings(q, campaign.id))).toHaveLength(1);
      await end(org, campaign.id);
    });

    it("a judgment Finding's evidence is closed: its keys, no body text, the media type and nothing else of the headers", async () => {
      const campaign = await running(org);
      const fresh = (proof: Record<string, unknown>) => raw(campaign.id, { evidence: proof });
      for (const proof of [
        { ...judged, note: "customer: Jane" },
        { ...judged, body: "customer: Jane" },
        { ...judged, excerpt: "customer: Jane" },
        { ...judged, headers: { "content-type": "application/json", server: "[present]" } },
        { ...judged, headers: { "content-type": "application/json; note=customer-jane" } },
        { ...judged, headers: { "content-type": "customer jane" } },
        { ...judged, headers: { "x-note": "customer" } },
        { ...judged, headers: "customer" },
        { ...judged, size_bucket: 5 },
        { ...judged, size_bucket: "customer" },
        evidence,
        (({ excerpt: _excerpt, ...rest }) => rest)(judged),
      ])
        expect(await sqlState(fresh(proof)), JSON.stringify(proof)).toBe("23514");
      expect(await sqlState(fresh({ ...judged, headers: {} }))).toBeUndefined();
      await end(org, campaign.id);
    });

    it("a verified Finding's header values are cut: one longer than 80 characters is refused", async () => {
      const campaign = await running(org);
      const entry = MODEL_FINDING_TABLE.server_version;
      const verified = (server: string) =>
        raw(campaign.id, {
          class: "server_version",
          check_id: entry.id,
          kind: entry.kind,
          title: entry.title,
          description: entry.description,
          severity: entry.severity,
          evidence: { ...evidence, headers: { server } },
        });
      expect(await sqlState(verified(`nginx/1.25 ${"x".repeat(80)}`))).toBe("23514");
      expect(await sqlState(verified("nginx/1.25.3"))).toBeUndefined();
      await end(org, campaign.id);
    });

    it("`repeated` is a judgment's state and `confirmed` a verified Finding's — whoever writes; the first evidence stays", async () => {
      const campaign = await running(org);
      expect(await report(org, campaign.id, "human_look", 2)).toBe("unverified");
      expect(await report(org, campaign.id, "stack_trace", 2)).toBe("unverified");
      const set = (checkId: string, sql: string) =>
        scope(org, (q) =>
          q.query(`UPDATE campaign_findings SET ${sql} WHERE campaign_id = $1 AND check_id = $2`, [
            campaign.id,
            checkId,
          ]),
        );
      expect(await sqlState(set(MODEL_FINDING_TABLE.human_look.id, "state = 'confirmed'"))).toBe("23514");
      expect(await sqlState(set(MODEL_FINDING_TABLE.stack_trace.id, "state = 'repeated'"))).toBe("23514");
      expect(await sqlState(raw(campaign.id, { path: "/z", state: "confirmed" }))).toBe("23514");
      // What the first response showed is what stays stored.
      expect(
        await sqlState(
          set(MODEL_FINDING_TABLE.human_look.id, `evidence = '${JSON.stringify({ ...judged, status: 204 })}'::jsonb`),
        ),
      ).toBe("23514");
      expect(await sqlState(set(MODEL_FINDING_TABLE.human_look.id, "state = 'repeated'"))).toBeUndefined();
      expect(await sqlState(set(MODEL_FINDING_TABLE.stack_trace.id, "state = 'confirmed'"))).toBeUndefined();
      await end(org, campaign.id);
      // And a stand-in's Finding has no such state.
      const standIn = await running(org, { model: false });
      expect(
        await sqlState(
          scope(org, (q) =>
            q.query(
              `INSERT INTO campaign_findings (organization_id, campaign_id, check_id, path, title, severity, state, evidence, first_seen_at, last_seen_at)
               VALUES ($1, $2, 'SH-01', '/', 't', 'low', 'repeated', $3::jsonb, now(), now())`,
              [org, standIn.id, JSON.stringify(evidence)],
            ),
          ),
        ),
      ).toBe("23514");
      await end(org, standIn.id);
    });

    it("a model Finding says where its path came from; a stand-in's says nothing; a row may be a control request", async () => {
      const campaign = await running(org);
      expect(await report(org, campaign.id, "human_look", 2, "/a", judged, "link")).toBe("unverified");
      expect(await report(org, campaign.id, "human_look", 2, "/b", judged, "seed")).toBe("unverified");
      expect(await report(org, campaign.id, "human_look", 2, "/c", judged, "literal")).toBe("unverified");
      expect(
        (await scope(org, (q) => listCampaignFindings(q, campaign.id))).map((finding) => [
          finding.path,
          finding.path_source,
        ]),
      ).toEqual([
        ["/a", "link"],
        ["/b", "seed"],
        ["/c", "literal"],
      ]);
      expect(await sqlState(raw(campaign.id, { path_source: null }))).toBe("23514");
      expect(await sqlState(raw(campaign.id, { path_source: "model" }))).toBe("23514");
      await scope(org, (q) =>
        insertCampaignRequest(
          q,
          org,
          campaign.id,
          { ...row(4, { target: "/.0123456789abcdef" }), source: "control" },
          new Date(T),
        ),
      );
      await scope(org, (q) =>
        settleCampaignRequest(q, campaign.id, row(4, { target: "/.0123456789abcdef", outcome: "sent", status: 404 })),
      );
      expect((await scope(org, (q) => listCampaignRequests(q, campaign.id))).at(-1)).toMatchObject({
        seq: 4,
        source: "control",
      });
      // Who sent what (the report's sentence): rows 2 and 3 are the model's.
      await scope(org, (q) => insertCampaignRequest(q, org, campaign.id, { ...row(5), source: "repeat" }, new Date(T)));
      await scope(org, (q) =>
        insertCampaignRequest(
          q,
          org,
          campaign.id,
          row(6, { outcome: "refused", reason: "not_a_link", target: null, asked: 0 }),
          new Date(T),
        ),
      );
      expect(await scope(org, (q) => countCampaignRequestSenders(q, campaign.id))).toEqual({
        ownership: 1,
        model: 2,
        repeats: 1,
        controls: 1,
      });
      await end(org, campaign.id);
      const standIn = await running(org, { model: false });
      expect(await scope(org, (q) => countCampaignRequestSenders(q, standIn.id))).toEqual({
        ownership: 0,
        model: 0,
        repeats: 0,
        controls: 0,
      });
      await end(org, standIn.id);
    });
  });
});
