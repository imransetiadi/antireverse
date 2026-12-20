import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { audit, systemActor } from "../src/audit.ts";
import { provisionProbeTenant } from "../src/probe/tenant.ts";
import { trimProbeTenant } from "../src/probe/trim.ts";
import { insertPolicyVersion } from "../src/stores/policies.ts";
import { createAppFor, createOrganization, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 28d (GA hardening, D-265): the probe Organization publishes a Policy and writes an audit entry every cycle.
// The trim keeps what the next cycle and an operator need and drops the rest, for the probe Organization only.

const NOW = new Date("2026-12-20T08:00:00.000Z");
const DAY = 86_400_000;

describe("trimming the probe Organization", () => {
  let api: TestApi;
  beforeAll(async () => {
    api = await makeTestApi();
  });
  afterAll(async () => {
    await api.close();
  });

  const count = async (sql: string, params: unknown[]): Promise<number> =>
    api.db.owner(async (q) => Number((await q.query<{ n: number }>(sql, params)).rows[0]?.n));

  it("keeps the newest Policy versions and the last day of audit entries, and the chain goes on", async () => {
    const tenant = await provisionProbeTenant({ db: api.db, now: () => new Date(NOW.getTime() - 10 * DAY) });
    const target = { organizationId: tenant.organizationId, appId: tenant.appId, environment: "production" as const };
    await api.db.tx({ organizationId: tenant.organizationId }, async (q) => {
      for (let index = 0; index < 30; index++) {
        await insertPolicyVersion(q, target, {
          rules: [],
          publishedAt: new Date(NOW.getTime() - (30 - index) * 3_600_000 * 8),
          publishedByKeyId: "usr_000000000000000000000000",
        });
        await audit(q, systemActor(tenant.organizationId), {
          action: "policy.publish",
          appId: tenant.appId,
          target: { kind: "app", id: tenant.appId },
          summary: `probe ${index}`,
          at: new Date(NOW.getTime() - (30 - index) * 3_600_000 * 8),
        });
      }
    });
    const versions = () =>
      count("SELECT count(*) AS n FROM policy_versions WHERE organization_id = $1", [tenant.organizationId]);
    const entries = () =>
      count("SELECT count(*) AS n FROM audit_entries WHERE organization_id = $1", [tenant.organizationId]);
    expect(await versions()).toBe(30);
    const before = await entries();

    const trimmed = await trimProbeTenant({ db: api.db, tenant, now: () => NOW, keepVersions: 10, keepAuditDays: 1 });
    expect(await versions()).toBe(10);
    expect(trimmed.versions).toBe(20);
    // The newest version survives: the Shield of the probe still finds its Policy.
    expect(
      await count("SELECT max(version) AS n FROM policy_versions WHERE organization_id = $1", [tenant.organizationId]),
    ).toBe(30);
    expect(await entries()).toBeLessThan(before);
    expect(
      await count("SELECT count(*) AS n FROM audit_entries WHERE organization_id = $1 AND at < $2::timestamptz", [
        tenant.organizationId,
        new Date(NOW.getTime() - DAY).toISOString(),
      ]),
    ).toBe(1); // the newest older entry stays, so the chain keeps a link

    // The chain still accepts the next entry.
    await api.db.tx({ organizationId: tenant.organizationId }, (q) =>
      audit(q, systemActor(tenant.organizationId), {
        action: "policy.publish",
        appId: tenant.appId,
        target: { kind: "app", id: tenant.appId },
        summary: "after the trim",
        at: NOW,
      }),
    );
  });

  it("never touches another Organization", async () => {
    const tenant = await provisionProbeTenant({ db: api.db, now: () => NOW });
    const other = await createOrganization(api, "Other");
    const target = {
      organizationId: other.organization.id,
      appId: (await createAppFor(api, other.admin_key.key)).app.id,
      environment: "production" as const,
    };
    const old = new Date(NOW.getTime() - 40 * DAY);
    await api.db.tx({ organizationId: other.organization.id }, async (q) => {
      for (let index = 0; index < 15; index++) {
        await insertPolicyVersion(q, target, {
          rules: [],
          publishedAt: old,
          publishedByKeyId: "usr_000000000000000000000000",
        });
      }
    });
    const rows = () =>
      count("SELECT count(*) AS n FROM policy_versions WHERE organization_id = $1", [other.organization.id]);
    const entries = () =>
      count("SELECT count(*) AS n FROM audit_entries WHERE organization_id = $1", [other.organization.id]);
    const [versionsBefore, entriesBefore] = [await rows(), await entries()];
    await trimProbeTenant({ db: api.db, tenant, now: () => NOW, keepVersions: 1, keepAuditDays: 0 });
    expect(await rows()).toBe(versionsBefore);
    expect(await entries()).toBe(entriesBefore);
  });
});
