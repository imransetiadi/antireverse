import {
  CAMPAIGN_FINDING_TABLE,
  type CampaignEvidence,
  SCANNER_ENGINE,
  type ScanFindingClass,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Queryable } from "../src/db/db.ts";
import {
  claimCampaign,
  insertCampaign,
  insertCampaignRequest,
  listCampaignFindings,
  listCampaignRequests,
  reportModelFinding,
  settleCampaignRequest,
} from "../src/stores/campaigns.ts";
import { createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 57, migration 0079 as the request role (`ar_app`): the log says which request came as if from another website,
// and the four classes are stored by the protocol's words.

const T = Date.parse("2026-12-24T10:00:00.000Z");

describe("migration 0079: more checks for APIs", () => {
  let api: TestApi;
  let org: string;
  let id: string;
  const scope = <R>(fn: (q: Queryable) => Promise<R>) => api.db.tx({ organizationId: org }, fn);
  const row = { method: "GET", target: "/v1/offers", asked: null, reason: null, failure: null } as const;

  beforeAll(async () => {
    api = await makeTestApi();
    org = (await createOrganization(api, "A")).organization.id;
    id = newId("cmp");
    await scope((q) =>
      insertCampaign(q, {
        organizationId: org,
        id,
        targetId: "tgt_0123456789abcdef01234567",
        host: "shop.acme-shop.io",
        roeId: "roe_0123456789abcdef01234567",
        roeSha256: "b".repeat(64),
        intensity: "safe-active",
        engine: SCANNER_ENGINE,
        createdBy: "key_0123456789abcdef01234567",
        createdAt: new Date(T),
      }),
    );
    await scope((q) => claimCampaign(q, id, new Date(T), "203.0.113.10"));
  });
  afterAll(async () => {
    await api.close();
  });

  const send = async (seq: number, over: { foreignOrigin?: true } = {}) => {
    const sending = { ...row, seq, outcome: "sending", status: null, bytes: 0, ms: 0, source: "listed" } as const;
    await scope((q) => insertCampaignRequest(q, org, id, { ...sending, ...over }, new Date(T)));
    await scope((q) => settleCampaignRequest(q, id, { ...row, seq, outcome: "sent", status: 200, bytes: 9, ms: 1 }));
  };

  it("a row says that its request came as if from another website, and only then", async () => {
    await send(1);
    await send(2, { foreignOrigin: true });
    await send(3);
    await send(4);
    const rows = await scope((q) => listCampaignRequests(q, id));
    expect(rows.map((entry) => entry.foreign_origin)).toEqual([undefined, true, undefined, undefined]);
    expect("foreign_origin" in (rows[0] as object)).toBe(false);
  });

  it("a refused request did not come from anywhere", async () => {
    const refused = { ...row, seq: 5, target: null, outcome: "refused", reason: "malformed_probe" } as const;
    await scope((q) =>
      insertCampaignRequest(
        q,
        org,
        id,
        { ...refused, asked: 0, status: null, bytes: 0, ms: 0, foreignOrigin: true },
        new Date(T),
      ),
    );
    expect((await scope((q) => listCampaignRequests(q, id))).at(-1)?.foreign_origin).toBeUndefined();
    const raw = scope((q) =>
      q.query(
        `INSERT INTO campaign_requests (organization_id, campaign_id, seq, at, outcome, reason, foreign_origin)
         VALUES ($1, $2, 6, now(), 'refused', 'malformed_probe', true)`,
        [org, id],
      ),
    );
    await expect(raw).rejects.toMatchObject({ code: "23514" });
  });

  it("the four classes are stored with their evidence", async () => {
    const names = [
      "cross_origin_readable",
      "old_version_open",
      "session_cookie_unprotected",
      "personal_answer_cacheable",
    ] as const satisfies readonly ScanFindingClass[];
    const proof: CampaignEvidence = {
      method: "GET",
      target: "/v1/offers",
      status: 200,
      headers: {},
      excerpt: "",
      truncated: false,
      location: null,
    };
    for (const [index, name] of names.entries())
      await scope((q) =>
        reportModelFinding(q, org, id, {
          class: name,
          seq: index + 1,
          path: "/v1/offers",
          path_source: "listed",
          evidence: name === "cross_origin_readable" ? { ...proof, foreign_origin: true } : proof,
          at: new Date(T),
        }),
      );
    const findings = await scope((q) => listCampaignFindings(q, id));
    expect(findings.map((finding) => finding.check_id).sort()).toEqual(["SC-14", "SC-15", "SC-16", "SC-17"]);
    for (const finding of findings) {
      expect(finding.title).toBe(CAMPAIGN_FINDING_TABLE[finding.class as ScanFindingClass].title);
      expect(finding.evidence.foreign_origin).toBe(finding.class === "cross_origin_readable" ? true : undefined);
    }
  });
});
