// Independent review of slice 28d (D-265), fixed in slice 28g: whose rows can the trim delete, and which?
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { audit, systemActor } from "../src/audit.ts";
import { PROBE_APP_NAME, PROBE_ORGANIZATION_NAME, provisionProbeTenant } from "../src/probe/tenant.ts";
import { trimProbeTenant } from "../src/probe/trim.ts";
import { currentVersion, insertPolicyVersion } from "../src/stores/policies.ts";
import { bearer, createAppFor, createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

const NOW = new Date("2026-12-20T08:00:00.000Z");
const DAY = 86_400_000;
const OLD = new Date(NOW.getTime() - 40 * DAY);
const USER = "usr_000000000000000000000000";

describe("review of slice 28d", () => {
  let api: TestApi;
  beforeAll(async () => {
    api = await makeTestApi();
  });
  afterAll(async () => {
    await api.close();
  });

  const count = async (sql: string, params: unknown[]): Promise<number> =>
    api.db.owner(async (q) => Number((await q.query<{ n: number }>(sql, params)).rows[0]?.n));
  const versionsOf = (id: string) =>
    count("SELECT count(*) AS n FROM policy_versions WHERE organization_id = $1", [id]);
  const entriesOf = (id: string) => count("SELECT count(*) AS n FROM audit_entries WHERE organization_id = $1", [id]);

  async function history(organizationId: string, appId: string, environment: "production" | "staging", n: number) {
    await api.db.tx({ organizationId }, async (q) => {
      for (let i = 0; i < n; i++) {
        await insertPolicyVersion(
          q,
          { organizationId, appId, environment },
          { rules: [], publishedAt: OLD, publishedByKeyId: USER },
        );
        await audit(q, systemActor(organizationId), {
          action: "policy.publish",
          appId,
          target: { kind: "app", id: appId },
          summary: `version ${i}`,
          at: OLD,
        });
      }
    });
  }
  async function customer(name: string, appName: string) {
    const made = await createOrganization(api, name);
    const appId = (await createAppFor(api, made.admin_key.key, { name: appName })).app.id;
    await history(made.organization.id, appId, "production", 60);
    return { organizationId: made.organization.id, appId, admin: made.admin_key.key };
  }

  it("leaves an Organization with the probe's own names alone, and its audit chain still verifies", async () => {
    const twin = await customer(PROBE_ORGANIZATION_NAME, PROBE_APP_NAME);
    const tenant = await provisionProbeTenant({ db: api.db, now: () => NOW });
    expect(tenant.organizationId).not.toBe(twin.organizationId);
    await history(tenant.organizationId, tenant.appId, "production", 60);
    const before = [await versionsOf(twin.organizationId), await entriesOf(twin.organizationId)];
    const trimmed = await trimProbeTenant({ db: api.db, tenant, now: () => NOW });
    expect(trimmed.versions).toBe(10);
    expect([await versionsOf(twin.organizationId), await entriesOf(twin.organizationId)]).toEqual(before);
    const verify = (await (await api.app.request("/v1/audit/verify", { headers: bearer(twin.admin) })).json()) as {
      verify: { valid: boolean };
    };
    expect(verify.verify.valid).toBe(true);
  });

  it("deletes nothing of an Organization that is not the registered probe Organization, even when handed one", async () => {
    await provisionProbeTenant({ db: api.db, now: () => NOW });
    const acme = await customer("Acme", "Shop");
    const before = { versions: await versionsOf(acme.organizationId), entries: await entriesOf(acme.organizationId) };
    await trimProbeTenant({
      db: api.db,
      tenant: { organizationId: acme.organizationId, appId: acme.appId },
      now: () => NOW,
    }).catch(() => {});
    expect({
      versions: await versionsOf(acme.organizationId),
      entries: await entriesOf(acme.organizationId),
    }).toEqual(before);
  });

  it("keeps the current Policy version of every Environment", async () => {
    const tenant = await provisionProbeTenant({ db: api.db, now: () => NOW });
    const of = (environment: "production" | "staging") => ({
      organizationId: tenant.organizationId,
      appId: tenant.appId,
      environment,
    });
    await history(tenant.organizationId, tenant.appId, "staging", 3);
    await history(tenant.organizationId, tenant.appId, "production", 60);
    const current = (environment: "production" | "staging") =>
      api.db.tx({ organizationId: tenant.organizationId }, (q) => currentVersion(q, of(environment)));
    const before = { production: await current("production"), staging: await current("staging") };
    await trimProbeTenant({ db: api.db, tenant, now: () => NOW });
    expect({ production: await current("production"), staging: await current("staging") }).toEqual(before);
  });

  it("holds under publishes that run at the same time: nothing fails and the newest version stays", async () => {
    const tenant = await provisionProbeTenant({ db: api.db, now: () => NOW });
    const target = { organizationId: tenant.organizationId, appId: tenant.appId, environment: "production" as const };
    const publish = () =>
      api.db.tx({ organizationId: tenant.organizationId }, async (q) => {
        const made = await insertPolicyVersion(q, target, { rules: [], publishedAt: NOW, publishedByKeyId: USER });
        await audit(q, systemActor(tenant.organizationId), {
          action: "policy.publish",
          target: { kind: "app", id: tenant.appId },
          summary: "at once",
          at: NOW,
        });
        return made.version;
      });
    const work: Promise<unknown>[] = [];
    const made: Promise<number>[] = [];
    for (let i = 0; i < 40; i++) {
      made.push(publish());
      work.push(trimProbeTenant({ db: api.db, tenant, now: () => NOW, keepVersions: 5, keepAuditDays: 0 }));
    }
    await Promise.all(work);
    const newest = Math.max(...(await Promise.all(made)));
    expect(await api.db.tx({ organizationId: tenant.organizationId }, (q) => currentVersion(q, target))).toBe(newest);
  });
});
