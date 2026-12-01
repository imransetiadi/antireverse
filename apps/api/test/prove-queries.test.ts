import {
  CurrentRulesOfEngagementResponseSchema,
  confirmationPhrase,
  type RulesOfEngagementContent,
  RulesOfEngagementResponseSchema,
  roeQueries,
  TargetResponseSchema,
  VerifyTargetResponseSchema,
} from "@antireverse/protocol";
import { rulesOfEngagementSha256 } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Resolver } from "../src/prove/verify.ts";
import { findVersion } from "../src/stores/rules-of-engagement.ts";
import { bearer, createOrganization, expectProblem, json, makeTestApi, type TestApi, withReason } from "./helpers.ts";

// Slice 15b, the owner's O-2: the signed `queries` field of the Rules of Engagement, through the API and the
// database (migration 0044). No network: a stand-in resolver.

const T0 = Date.parse("2026-11-16T10:00:00.000Z");
const txt = new Map<string, string[][]>();
const resolver: Resolver = {
  async txt(name) {
    const records = txt.get(name);
    if (records === undefined) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    return records;
  },
  async addresses() {
    throw new Error("not used");
  },
};

let api: TestApi;
let admin: string;
let organizationId: string;
let targetId: string;

const content = (over: Partial<RulesOfEngagementContent> = {}): RulesOfEngagementContent => ({
  scope: [targetId],
  exclusions: ["/admin"],
  intensity: "safe-active",
  window: { days: ["mon", "tue", "wed", "thu", "fri"], from: "09:00", to: "17:00" },
  contacts: ["security@acme-shop.io"],
  ...over,
});
const sign = (body: Record<string, unknown>) =>
  api.app.request(
    "/v1/rules-of-engagement",
    json({ ...body, confirm: confirmationPhrase("safe-active") }, withReason(bearer(admin))),
  );

beforeAll(async () => {
  api = await makeTestApi({
    now: () => new Date(T0),
    prove: { resolver, fetcher: async () => ({ ok: false, reason: "status" }) },
  });
  const org = await createOrganization(api, "Acme");
  admin = org.admin_key.key;
  organizationId = org.organization.id;
  const created = TargetResponseSchema.parse(
    await (await api.app.request("/v1/targets", json({ host: "queries.acme-shop.io" }, bearer(admin)))).json(),
  );
  txt.set("_airverse-challenge.queries.acme-shop.io", [[`airverse-verification=${created.verification.file_content}`]]);
  const verified = VerifyTargetResponseSchema.parse(
    await (
      await api.app.request(`/v1/targets/${created.target.id}/verify`, { method: "POST", headers: bearer(admin) })
    ).json(),
  );
  expect(verified.target.status).toBe("verified");
  targetId = created.target.id;
});

afterAll(async () => {
  await api.close();
});

describe("signing Rules of Engagement with the queries field", () => {
  it("Rules signed without it are stored as none, answer as before, and hash as before", async () => {
    const res = await sign(content());
    expect(res.status).toBe(201);
    const { version } = RulesOfEngagementResponseSchema.parse(await res.json());
    expect(version).not.toHaveProperty("queries");
    expect(roeQueries(version)).toBe("none");
    expect(version.content_sha256).toBe(rulesOfEngagementSha256(content()));
    const stored = await api.db.tx({ organizationId }, (q) =>
      q.query<{ queries: string }>("SELECT queries FROM rules_of_engagement WHERE id = $1", [version.id]),
    );
    expect(stored.rows).toEqual([{ queries: "none" }]);
    expect(await api.db.tx({ organizationId }, (q) => findVersion(q, version.id))).toEqual(version);
  });

  it("Rules signed with queries allowed say so, in the version, the hash, the database and the audit entry", async () => {
    const res = await sign({ ...content(), queries: "allowed" });
    expect(res.status).toBe(201);
    const { version } = RulesOfEngagementResponseSchema.parse(await res.json());
    expect(version.queries).toBe("allowed");
    expect(version.content_sha256).toBe(rulesOfEngagementSha256({ ...content(), queries: "allowed" }));
    expect(version.content_sha256).not.toBe(rulesOfEngagementSha256(content()));
    const current = CurrentRulesOfEngagementResponseSchema.parse(
      await (await api.app.request("/v1/rules-of-engagement/current", { headers: bearer(admin) })).json(),
    );
    expect(current.version).toEqual(version);
    expect(await api.db.tx({ organizationId }, (q) => findVersion(q, version.id))).toEqual(version);
    const entries = await api.db.tx({ organizationId }, (q) =>
      q.query<{ summary: string }>("SELECT summary FROM audit_entries WHERE target_id = $1", [version.id]),
    );
    expect(entries.rows[0]?.summary).toContain("query strings allowed");
  });

  it("an explicit none is none; any other value is refused", async () => {
    const none = RulesOfEngagementResponseSchema.parse(
      await (await sign({ ...content(), queries: "none" })).json(),
    ).version;
    expect(none).not.toHaveProperty("queries");
    expect(none.content_sha256).toBe(rulesOfEngagementSha256(content()));
    expect((await expectProblem(await sign({ ...content(), queries: "all" }), 400)).type).toMatch(/validation$/);
  });

  it("the database takes no other value, and a version stays immutable", async () => {
    await expect(
      api.db.tx({ organizationId }, (q) =>
        q.query("UPDATE rules_of_engagement SET queries = 'allowed' WHERE queries = 'none'"),
      ),
    ).rejects.toThrow();
    await expect(
      api.db.tx({ organizationId }, (q) =>
        q.query(
          `INSERT INTO rules_of_engagement (organization_id, id, version, scope, exclusions, intensity, window_days,
             window_from, window_to, contacts, signed_by, signed_at, content_sha256, queries)
           SELECT organization_id, 'roe_ffffffffffffffffffffffff', 99, scope, exclusions, intensity, window_days,
             window_from, window_to, contacts, signed_by, signed_at, content_sha256, 'some'
           FROM rules_of_engagement LIMIT 1`,
        ),
      ),
    ).rejects.toThrow(/check/i);
  });

  it("findVersion answers null for an id that is not the Organization's", async () => {
    expect(await api.db.tx({ organizationId }, (q) => findVersion(q, "roe_000000000000000000000000"))).toBeNull();
  });
});
