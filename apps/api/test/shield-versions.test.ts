import {
  AppSetupResponseSchema,
  type Environment,
  type EnvironmentShieldVersions,
  SHIELD_VERSION_LIMITS,
  type ShieldEvent,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { insertEvents } from "../src/stores/events.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  expectNoKeyLogged,
  expectProblem,
  json,
  makeTestApi,
  put,
  shieldEvent,
  type TestApi,
} from "./helpers.ts";

// Slice 56 (D-421, D-428, D-430): the API keeps which Shield versions an App Environment reports, and answers them with the set-up.

const T0 = Date.parse("2026-12-24T08:00:00.000Z");
const MINUTE = 60_000;
const iso = (ms: number): string => new Date(ms).toISOString();

describe("the Shield versions of an App", () => {
  let api: TestApi;
  const clock = { now: new Date(T0) };
  let adminA: string;
  let adminB: string;

  beforeAll(async () => {
    api = await makeTestApi({ now: () => clock.now });
    adminA = (await createOrganization(api, "Organization A")).admin_key.key;
    adminB = (await createOrganization(api, "Organization B")).admin_key.key;
  });
  afterAll(async () => {
    await api.close();
  });

  async function freshApp(environment: Environment = "production") {
    const created = await createAppFor(api, adminA, { name: "Storefront", environment });
    return { appId: created.app.id, shieldKey: created.shield_key.key };
  }

  async function report(
    shieldKey: string,
    at: number,
    version: string,
    more: { name?: string; events?: ShieldEvent[] } = {},
  ): Promise<{ accepted: number; duplicates: number }> {
    clock.now = new Date(at);
    const batch = {
      ...batchOf(more.events ?? [shieldEvent(at)]),
      sdk: { name: more.name ?? "shield-node", version },
    };
    const res = await api.app.request("/v1/events", json(batch, bearer(shieldKey)));
    expect(res.status, version).toBe(202);
    return (await res.json()) as { accepted: number; duplicates: number };
  }

  async function versionsOf(appId: string, key = adminA): Promise<EnvironmentShieldVersions[]> {
    const res = await api.app.request(`/v1/apps/${appId}/setup`, { headers: bearer(key) });
    expect(res.status).toBe(200);
    const { shield_versions: versions } = AppSetupResponseSchema.parse(await res.json());
    expect(versions).toBeDefined();
    return versions ?? [];
  }
  const seen = (version: string, first: number, last = first) => ({
    version,
    first_seen_at: iso(first),
    last_seen_at: iso(last),
  });
  const organizationOf = async (appId: string) => {
    const { rows } = await api.db.owner((q) =>
      q.query<{ organization_id: string }>("SELECT organization_id FROM apps WHERE id = $1", [appId]),
    );
    return rows[0]?.organization_id as string;
  };
  /** The row's transaction: another one after a write, the same one while nothing is written. */
  const writeOf = async (appId: string) =>
    (
      await api.db.owner((q) =>
        q.query<{ written: string }>("SELECT xmin::text AS written FROM shield_versions WHERE app_id = $1", [appId]),
      )
    ).rows.map((row) => row.written);

  it("has nothing to say before the first batch", async () => {
    const { appId } = await freshApp();
    expect(await versionsOf(appId)).toEqual([]);
  });

  it("says each version that reports, the latest seen first, with its first and last time", async () => {
    const { appId, shieldKey } = await freshApp();
    await report(shieldKey, T0, "0.2.0");
    expect(await versionsOf(appId)).toEqual([{ environment: "production", versions: [seen("0.2.0", T0)] }]);
    // A rolling deployment: both report.
    await report(shieldKey, T0 + 30 * MINUTE, "0.3.0");
    await report(shieldKey, T0 + 31 * MINUTE, "0.2.0");
    expect(await versionsOf(appId)).toEqual([
      {
        environment: "production",
        versions: [seen("0.2.0", T0, T0 + 31 * MINUTE), seen("0.3.0", T0 + 30 * MINUTE)],
      },
    ]);
  });

  it("writes the last time again only when it is ten minutes old, and never moves it back", async () => {
    const { appId, shieldKey } = await freshApp();
    const renew = SHIELD_VERSION_LIMITS.renewMs;
    await report(shieldKey, T0, "0.3.0");
    const first = await writeOf(appId);
    await report(shieldKey, T0 + 1, "0.3.0");
    await report(shieldKey, T0 + renew - 1, "0.3.0");
    expect(await writeOf(appId)).toEqual(first);
    expect((await versionsOf(appId))[0]?.versions).toEqual([seen("0.3.0", T0)]);
    await report(shieldKey, T0 + renew, "0.3.0");
    expect(await writeOf(appId)).not.toEqual(first);
    expect((await versionsOf(appId))[0]?.versions).toEqual([seen("0.3.0", T0, T0 + renew)]);
    // An API process whose clock is behind: the first time is the earlier one, the last time stays.
    await report(shieldKey, T0 - MINUTE, "0.3.0");
    expect((await versionsOf(appId))[0]?.versions).toEqual([seen("0.3.0", T0 - MINUTE, T0 + renew)]);
  });

  it("keeps ten versions: a new one takes the place of the one unseen for the longest", async () => {
    const { appId, shieldKey } = await freshApp();
    for (let n = 0; n < SHIELD_VERSION_LIMITS.perEnvironment; n++) await report(shieldKey, T0 + n * MINUTE, `1.0.${n}`);
    // The first one is heard again, so the second is the one unseen for the longest.
    await report(shieldKey, T0 + 20 * MINUTE, "1.0.0");
    await report(shieldKey, T0 + 21 * MINUTE, "2.0.0");
    const kept = (await versionsOf(appId))[0]?.versions.map((entry) => entry.version);
    expect(kept).toEqual(["2.0.0", "1.0.0", "1.0.9", "1.0.8", "1.0.7", "1.0.6", "1.0.5", "1.0.4", "1.0.3", "1.0.2"]);
  });

  it("does not keep another sender or a text that is no version, and accepts the batch", async () => {
    const { appId, shieldKey } = await freshApp();
    expect(await report(shieldKey, T0, "0.3.0", { name: "shield-python" })).toEqual({ accepted: 1, duplicates: 0 });
    const texts = ["", "latest", "v0.3.0", "0.3", "<b>0.3.0</b>", "0.0.9-call-support.evil.example", "10000.0.0"];
    for (const version of texts) {
      clock.now = new Date(T0);
      const batch = { ...batchOf([shieldEvent(T0)]), sdk: { name: "shield-node", version } };
      const res = await api.app.request("/v1/events", json(batch, bearer(shieldKey)));
      expect(res.status, JSON.stringify(version)).toBe(202);
    }
    expect(await versionsOf(appId)).toEqual([]);
  });

  it("the table takes the longest version that the ingest lets through, and none that it does not", async () => {
    const { appId, shieldKey } = await freshApp();
    for (const version of ["0.0.0", "9999.9999.9999"]) await report(shieldKey, T0, version);
    expect((await versionsOf(appId))[0]?.versions.map((entry) => entry.version)).toEqual(["9999.9999.9999", "0.0.0"]);
    const scope = { organizationId: await organizationOf(appId) };
    for (const version of ["10000.0.0", "01.2.3", "0.3.0-rc.1", "0.3"]) {
      const call = "SELECT shield_version_seen($1, 'production', $2, now())";
      await expect(
        api.db.tx(scope, (q) => q.query(call, [appId, version])),
        version,
      ).rejects.toMatchObject({ code: "23514" });
    }
  });

  it("does not take a batch that stores nothing for a report", async () => {
    const { appId, shieldKey } = await freshApp();
    const events = [shieldEvent(T0)];
    await report(shieldKey, T0, "0.2.0", { events });
    expect(await report(shieldKey, T0 + 60 * MINUTE, "0.3.0", { events })).toEqual({ accepted: 0, duplicates: 1 });
    expect((await versionsOf(appId))[0]?.versions).toEqual([seen("0.2.0", T0)]);
  });

  it("holds the Environments apart, production first", async () => {
    const { appId, shieldKey } = await freshApp("development");
    await report(shieldKey, T0 + 5 * MINUTE, "0.3.0");
    // As the ingest stores a batch that came with a key of production.
    const organizationId = await organizationOf(appId);
    const origin = { organizationId, appId, environment: "production" as const, receivedAt: new Date(T0) };
    await api.db.tx({ organizationId }, (q) =>
      insertEvents(q, { ...origin, shieldVersion: "0.2.0" }, [shieldEvent(T0)]),
    );
    expect(await versionsOf(appId)).toEqual([
      { environment: "production", versions: [seen("0.2.0", T0)] },
      { environment: "development", versions: [seen("0.3.0", T0 + 5 * MINUTE)] },
    ]);
  });

  it("counts in each Environment by itself: what one keeps takes no place in another", async () => {
    const { appId, shieldKey } = await freshApp("development");
    const organizationId = await organizationOf(appId);
    const store = (environment: Environment, at: number, shieldVersion: string) =>
      api.db.tx({ organizationId }, (q) =>
        insertEvents(q, { organizationId, appId, environment, receivedAt: new Date(at), shieldVersion }, [
          shieldEvent(at),
        ]),
      );
    await store("production", T0, "0.2.0");
    // The same version a minute later in another Environment is its first report there.
    await store("staging", T0 + MINUTE, "0.2.0");
    // Ten later versions in a third one push nothing out of the first two.
    for (let n = 0; n < SHIELD_VERSION_LIMITS.perEnvironment; n++)
      await report(shieldKey, T0 + (2 + n) * MINUTE, `1.0.${n}`);
    const [production, staging, development] = await versionsOf(appId);
    expect(production).toEqual({ environment: "production", versions: [seen("0.2.0", T0)] });
    expect(staging).toEqual({ environment: "staging", versions: [seen("0.2.0", T0 + MINUTE)] });
    expect(development?.versions).toHaveLength(SHIELD_VERSION_LIMITS.perEnvironment);
    // And a second version in the first one pushes nothing out of it, though thirteen are kept in all.
    await store("production", T0 + 20 * MINUTE, "0.3.0");
    expect((await versionsOf(appId))[0]?.versions).toEqual([seen("0.3.0", T0 + 20 * MINUTE), seen("0.2.0", T0)]);
  });

  it("is tenant-isolated: another Organization's App, an unknown App and a malformed id are not found", async () => {
    const { appId, shieldKey } = await freshApp();
    await report(shieldKey, T0, "0.2.0");
    const ask = (id: string, key: string) => api.app.request(`/v1/apps/${id}/setup`, { headers: bearer(key) });
    const bodies = await Promise.all(
      [await ask(appId, adminB), await ask(newId("app"), adminA), await ask("app_1", adminA)].map((res) =>
        expectProblem(res, 404),
      ),
    );
    expect(bodies[0]).toEqual(bodies[1]);
  });

  it("is for admin keys only: a Shield key gets 403, no key 401; and it is read only", async () => {
    const { appId, shieldKey } = await freshApp();
    const path = `/v1/apps/${appId}/setup`;
    await expectProblem(await api.app.request(path, { headers: bearer(shieldKey) }), 403);
    await expectProblem(await api.app.request(path), 401);
    await expectProblem(await api.app.request(path, put({}, bearer(adminA))), 404);
  });

  it("is written by the ingest alone: the request role can read the table and nothing else", async () => {
    const { appId, shieldKey } = await freshApp();
    await report(shieldKey, T0, "0.2.0");
    const scope = { organizationId: await organizationOf(appId) };
    for (const sql of [
      "UPDATE shield_versions SET version = '9.9.9'",
      "DELETE FROM shield_versions",
      `INSERT INTO shield_versions (organization_id, app_id, environment, version, first_seen_at, last_seen_at)
       SELECT organization_id, app_id, environment, '9.9.9', now(), now() FROM shield_versions LIMIT 1`,
    ]) {
      await expect(
        api.db.tx(scope, (q) => q.query(sql)),
        sql,
      ).rejects.toMatchObject({ code: "42501" });
    }
    const call = "SELECT shield_version_seen($1, 'production', '1.0.0', now())";
    await expect(api.db.tx("none", (q) => q.query(call, [appId]))).rejects.toMatchObject({ code: "42501" });
    await expect(api.db.tx({ organizationId: newId("org") }, (q) => q.query(call, [appId]))).rejects.toMatchObject({
      code: "42501",
    });
  });

  it("logs no key", () => {
    expectNoKeyLogged(api);
  });
});
