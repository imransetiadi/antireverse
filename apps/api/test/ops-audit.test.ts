import { createHash, randomBytes, randomUUID } from "node:crypto";
import { ListOpsAuditResponseSchema, OpsAuditVerifyResponseSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import { bearer, createOrganization, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 18i, step A (D-205): the operator chain. Every operator switch writes one entry, both ways, into an
// append-only, hash-chained log of its own (`ops_audit_entries`, owner-only), readable at `GET /v1/ops/audit` and
// verifiable at `GET /v1/ops/audit/verify`, behind the operator token. The Campaign kill switch and its lift are
// checked in campaign-routes.test.ts as well.

const T0 = Date.parse("2026-12-09T10:00:00.000Z");
const OPS = "ops-token-for-operator-chain-tests-0001";

interface Entry {
  id: string;
  seq: number;
  at: string;
  action: string;
  organization_id?: string;
  target: { kind: string; id: string };
  reason: string;
  summary: string;
  request_id: string;
  prev_hash: string;
  hash: string;
}
interface Verify {
  verify: { valid: boolean; entries: number; last_seq: number; first_broken_seq: number | null };
  head: { seq: number; hash: string; at: string };
}

describe("the operator chain", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  const service: CampaignService & { enabled: boolean } = {
    enabled: true,
    wake: () => {},
    abort: async () => {},
    isActive: () => false,
    cut: async () => {},
    operatorStop: async () => 0,
    activeCount: async () => 0,
  };

  const ops = (path: string, payload?: unknown, token: string | null = OPS) =>
    api.app.request(
      path,
      payload === undefined
        ? { headers: token === null ? {} : bearer(token) }
        : json(payload, token === null ? {} : bearer(token)),
    );

  async function chain(): Promise<Entry[]> {
    const all: Entry[] = [];
    let cursor: string | null = null;
    do {
      const res: Response = await ops(`/v1/ops/audit?limit=200${cursor === null ? "" : `&cursor=${cursor}`}`);
      expect(res.status).toBe(200);
      const body = await res.json();
      // Every entry the API hands out is a protocol entry whose hash holds.
      ListOpsAuditResponseSchema.parse(body);
      const page = body as { entries: Entry[]; next_cursor: string | null };
      all.push(...page.entries);
      cursor = page.next_cursor;
    } while (cursor !== null);
    return all.reverse();
  }

  async function verify(): Promise<Verify> {
    const res = await ops("/v1/ops/audit/verify");
    expect(res.status).toBe(200);
    return OpsAuditVerifyResponseSchema.parse(await res.json()) as Verify;
  }

  /** The entries a call adds to the chain. */
  async function added(call: () => Response | Promise<Response>, status = 200): Promise<Entry[]> {
    const before = (await chain()).length;
    const res = await call();
    expect(res.status, await res.clone().text()).toBe(status);
    return (await chain()).slice(before);
  }

  beforeAll(async () => {
    api = await makeTestApi({ now, campaigns: service, opsToken: OPS });
  });
  afterAll(async () => {
    await api.close();
  });

  it("records throwing the Campaign kill switch with nothing running, and lifting it, each with the reason", async () => {
    const thrown = await added(() => ops("/v1/ops/prove/kill", { reason: "Incident 12: runaway agent" }));
    expect(thrown.map((entry) => [entry.action, entry.reason, entry.target])).toEqual([
      ["prove.kill", "Incident 12: runaway agent", { kind: "platform", id: "campaigns" }],
    ]);
    const lifted = await added(() => ops("/v1/ops/prove/enable", { reason: "Incident 12 closed" }));
    expect(lifted.map((entry) => [entry.action, entry.reason, entry.target])).toEqual([
      ["prove.enable", "Incident 12 closed", { kind: "platform", id: "campaigns" }],
    ]);
    expect(lifted[0]?.at).toBe(now().toISOString());
  });

  it("records a suspension, a resumption and every model switch: one entry each", async () => {
    const org = (await createOrganization(api, "Suspended Org")).organization.id;
    const cases: Array<[string, string, { kind: string; id: string }]> = [
      [`/v1/ops/prove/organizations/${org}/suspend`, "prove.organization.suspend", { kind: "organization", id: org }],
      [`/v1/ops/prove/organizations/${org}/resume`, "prove.organization.resume", { kind: "organization", id: org }],
      ["/v1/ops/prove/model/disable", "prove.model.disable", { kind: "platform", id: "campaign_model" }],
      ["/v1/ops/prove/model/enable", "prove.model.enable", { kind: "platform", id: "campaign_model" }],
      ["/v1/ops/prove/model/clear-anomaly", "prove.model.clear_anomaly", { kind: "platform", id: "campaign_model" }],
    ];
    for (const [path, action, target] of cases) {
      const reason = `Reason for ${action}`;
      const entries = await added(() => ops(path, { reason }));
      expect(entries.map((entry) => [entry.action, entry.reason, entry.target])).toEqual([[action, reason, target]]);
    }
    const suspensions = (await chain()).filter((entry) => entry.action.startsWith("prove.organization."));
    expect(suspensions.every((entry) => entry.organization_id === org)).toBe(true);
  });

  it("writes nothing for a refused request: no reason, a wrong token, an unknown Organization", async () => {
    expect(await added(() => ops("/v1/ops/prove/kill", {}), 400)).toEqual([]);
    expect(await added(() => ops("/v1/ops/prove/kill", { reason: "x" }, "wrong-token"), 401)).toEqual([]);
    expect(
      await added(() => ops("/v1/ops/prove/organizations/org_ffffffffffffffffffffffff/suspend", { reason: "x" }), 404),
    ).toEqual([]);
  });

  it("review 1: names each entry's request in the X-Request-Id header of the response that wrote it", async () => {
    const org = (await createOrganization(api, "Header Org")).organization.id;
    for (const path of [
      "/v1/ops/prove/kill",
      "/v1/ops/prove/enable",
      "/v1/ops/prove/model/disable",
      "/v1/ops/prove/model/enable",
      "/v1/ops/prove/model/clear-anomaly",
      `/v1/ops/prove/organizations/${org}/suspend`,
      `/v1/ops/prove/organizations/${org}/resume`,
    ]) {
      let header: string | null = null;
      const entries = await added(async () => {
        const res = await ops(path, { reason: "Header check" });
        header = res.headers.get("x-request-id");
        return res;
      });
      expect(header, path).not.toBeNull();
      expect(entries.map((entry) => entry.request_id)).toEqual([header]);
    }
  });

  it("review 3: says when a repeated kill or lift changed nothing", async () => {
    const summaries: string[] = [];
    for (const path of ["/v1/ops/prove/enable", "/v1/ops/prove/kill", "/v1/ops/prove/kill", "/v1/ops/prove/enable"]) {
      const [entry] = await added(() => ops(path, { reason: "Repeat check" }));
      summaries.push(entry?.summary ?? "");
    }
    const [, thrown, thrownAgain, lifted] = summaries;
    expect(thrown).not.toMatch(/already/);
    expect(thrownAgain).toMatch(/\(it was thrown already\)\.$/);
    expect(lifted).not.toMatch(/already/);
    const again = await added(() => ops("/v1/ops/prove/enable", { reason: "Repeat check" }));
    expect(again[0]?.summary).toMatch(/\(it was lifted already\)\.$/);
  });

  it("review 2: refuses deleting, truncating or rewriting the head, by the owner too, and the switches keep working", async () => {
    for (const sql of [
      "DELETE FROM ops_audit_head",
      "TRUNCATE ops_audit_head",
      "UPDATE ops_audit_head SET seq = 0, hash = repeat('0', 64)",
    ]) {
      await expect(
        api.db.owner((q) => q.query(sql)),
        sql,
      ).rejects.toThrow(/operator chain/);
      await expect(
        api.db.tx("none", (q) => q.query(sql)),
        sql,
      ).rejects.toThrow();
    }
    expect((await added(() => ops("/v1/ops/prove/kill", { reason: "After the head attempts" }))).length).toBe(1);
    expect((await verify()).verify.valid).toBe(true);
  });

  it("chains every entry from the genesis hash and verifies", async () => {
    await ops("/v1/ops/prove/kill", { reason: "Chain check" });
    await ops("/v1/ops/prove/enable", { reason: "Chain check over" });
    const entries = await chain();
    expect(entries.map((entry) => entry.seq)).toEqual(entries.map((_, index) => index + 1));
    expect(entries[0]?.prev_hash).toBe("0".repeat(64));
    for (let index = 1; index < entries.length; index++) {
      expect(entries[index]?.prev_hash).toBe(entries[index - 1]?.hash);
    }
    expect(entries.every((entry) => /^opa_[0-9a-f]{24}$/.test(entry.id))).toBe(true);
    const result = await verify();
    expect(result.verify).toEqual({
      valid: true,
      entries: entries.length,
      last_seq: entries.length,
      first_broken_seq: null,
    });
    expect(result.head).toMatchObject({ seq: entries.length, hash: entries.at(-1)?.hash });
  });

  it("refuses UPDATE, DELETE and TRUNCATE of an entry, by the request role and by the owner alike", async () => {
    await ops("/v1/ops/prove/kill", { reason: "Append-only check" });
    for (const sql of [
      "UPDATE ops_audit_entries SET summary = 'Nothing happened.'",
      "DELETE FROM ops_audit_entries",
      "TRUNCATE ops_audit_entries",
      "INSERT INTO ops_audit_head (singleton, seq, hash) VALUES (false, 0, repeat('0', 64))",
    ]) {
      await expect(
        api.db.tx("none", (q) => q.query(sql)),
        sql,
      ).rejects.toThrow();
    }
    for (const sql of [
      "UPDATE ops_audit_entries SET summary = 'Nothing happened.'",
      "DELETE FROM ops_audit_entries",
      "TRUNCATE ops_audit_entries",
    ]) {
      await expect(
        api.db.owner((q) => q.query(sql)),
        sql,
      ).rejects.toThrow(/append-only/);
    }
    // An entry that does not follow the head is refused, by the owner too.
    await expect(
      api.db.owner((q) =>
        q.query(
          `INSERT INTO ops_audit_entries (id, seq, at, action, target_kind, target_id, reason, summary, request_id,
             prev_hash, hash) VALUES ($1, 1, now(), 'prove.kill', 'platform', 'campaigns', 'r', 's', $2, $3, $3)`,
          [`opa_${randomBytes(12).toString("hex")}`, randomUUID(), "0".repeat(64)],
        ),
      ),
    ).rejects.toThrow(/follow the head/);
    expect((await verify()).verify.valid).toBe(true);
  });

  it("fails verification at a forged row that follows the head but whose hash does not hold", async () => {
    await ops("/v1/ops/prove/kill", { reason: "Before the forgery" });
    const entries = await chain();
    const last = entries.at(-1) as Entry;
    // The owner, past every grant, writes an entry that the trigger accepts (it links to the head) but that the API
    // never wrote: its hash is not the hash of its members.
    const forgedHash = createHash("sha256").update("forged").digest("hex");
    await api.db.owner((q) =>
      q.query(
        `INSERT INTO ops_audit_entries (id, seq, at, action, target_kind, target_id, reason, summary, request_id,
           prev_hash, hash) VALUES ($1, $2, now(), 'prove.enable', 'platform', 'campaigns', 'forged', 'forged', $3,
           $4, $5)`,
        [`opa_${randomBytes(12).toString("hex")}`, last.seq + 1, randomUUID(), last.hash, forgedHash],
      ),
    );
    expect((await verify()).verify).toEqual({
      valid: false,
      entries: last.seq + 1,
      last_seq: last.seq + 1,
      first_broken_seq: last.seq + 1,
    });
  });

  it("answers 401 to a tenant key and to no token; 404 without an operator token configured", async () => {
    const created = await createOrganization(api, "Tenant");
    for (const path of ["/v1/ops/audit", "/v1/ops/audit/verify"]) {
      expect((await ops(path, undefined, created.admin_key.key)).status).toBe(401);
      expect((await ops(path, undefined, null)).status).toBe(401);
    }
    const bare = await makeTestApi({ campaigns: service });
    try {
      for (const path of ["/v1/ops/audit", "/v1/ops/audit/verify"]) {
        expect((await bare.app.request(path, { headers: bearer(OPS) })).status).toBe(404);
      }
    } finally {
      await bare.close();
    }
  });
});
