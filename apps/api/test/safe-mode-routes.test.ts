import {
  AppSafeModeResponseSchema,
  AuditVerifyResponseSchema,
  type BundlePayload,
  ListAuditResponseSchema,
  ListEventsResponseSchema,
  ListOpsAuditResponseSchema,
  type OpsAuditEntry,
  OpsAuditVerifyResponseSchema,
  PolicyResponseSchema,
  PolicyVersionsResponseSchema,
  type StoredEvent,
  SwitchesResponseSchema,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { Queryable } from "../src/db/db.ts";
import { insertKey } from "../src/stores/keys.ts";
import { appOrganization, enableSafeMode } from "../src/stores/safe-mode.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  expectNoKeyLogged,
  expectProblem,
  fetchBundle,
  json,
  makeTestApi,
  publishPolicy,
  put,
  shieldEvent,
  TEST_REASON,
  type TestApi,
  withReason,
} from "./helpers.ts";

// Slice 18i, step B: App safe mode (D-197 to D-200, D-205, D-207, D-209). One App Environment's bundle is served with
// every Rule and every Virtual patch in Monitor and an informational `safe_mode` member, while the stored Policy stays
// as it is; Containments keep enforcing. The admin key throws and lifts it with a reason
// (`PUT /v1/apps/:appId/environments/:environment/safe-mode`), and so does the operator
// (`POST /v1/ops/safe-mode/apps/:appId/environments/:environment/{enable,disable}`, `{ reason }`). Each change writes
// one entry in the Organization's chain; the operator's also one in the operator chain. `GET /v1/switches` shows it;
// Events recorded during it read back marked.

const T0 = Date.parse("2026-12-09T10:00:00.000Z");
const OPS = "ops-token-for-safe-mode-tests-0001";
const OPERATOR_REASON = "Platform change 42 blocks real users";

const ADMIN = { name: "Admin", path: "/api/admin/**", mode: "enforce" };
const SIGNED = {
  name: "Signed export",
  path: "/api/export",
  methods: ["POST"],
  mode: "enforce",
  requires: "signature",
};
const LIMITED = {
  name: "Login limit",
  path: "/login",
  methods: ["POST"],
  mode: "enforce",
  limit: { requests: 5, window_s: 60, key: "ip" },
};
const WATCHED = { name: "Watch", path: "/api/watch", mode: "monitor" };

interface Tenant {
  organizationId: string;
  adminKey: string;
  appId: string;
  /** Production. */
  shieldKey: string;
  stagingKey: string;
}

interface Entry {
  action: string;
  actor: { kind: string; key_id?: string };
  app_id?: string;
  target: { kind: string; id: string };
  reason?: string;
  summary: string;
}

/** Every Rule mode of a bundle, member by member. */
function modes(payload: BundlePayload): string[] {
  return [...payload.rules, ...(payload.signature_rules ?? []), ...(payload.limit_rules ?? [])].map(
    (rule) => rule.mode,
  );
}

describe("App safe mode (slice 18i, step B)", () => {
  let api: TestApi;
  let publicKey: string;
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
  let a: Tenant;
  let b: Tenant;

  async function tenant(name: string): Promise<Tenant> {
    const organization = await createOrganization(api, name);
    const created = await createAppFor(api, organization.admin_key.key, {
      name: "Storefront",
      environment: "production",
    });
    const generated = generateKey("shield", "staging");
    await api.db.tx({ organizationId: organization.organization.id }, (q) =>
      insertKey(q, {
        id: newId("key"),
        organizationId: organization.organization.id,
        kind: "shield",
        appId: created.app.id,
        environment: "staging",
        generated,
      }),
    );
    api.issuedKeys.push(generated.key);
    const t = {
      organizationId: organization.organization.id,
      adminKey: organization.admin_key.key,
      appId: created.app.id,
      shieldKey: created.shield_key.key,
      stagingKey: generated.key,
    };
    await publishPolicy(api, t.adminKey, t.appId, "production", [ADMIN, SIGNED, LIMITED, WATCHED]);
    await publishPolicy(api, t.adminKey, t.appId, "staging", [ADMIN]);
    return t;
  }

  const path = (t: Tenant, environment: string, appId = t.appId) =>
    `/v1/apps/${appId}/environments/${environment}/safe-mode`;
  const setSafeMode = (t: Tenant, environment: string, on: boolean, headers: Record<string, string> = {}) =>
    api.app.request(path(t, environment), put({ on }, { ...bearer(t.adminKey), ...headers }));
  const operator = (appId: string, environment: string, verb: "enable" | "disable", body: unknown, token = OPS) =>
    api.app.request(
      `/v1/ops/safe-mode/apps/${appId}/environments/${environment}/${verb}`,
      json(body, token === "" ? {} : bearer(token)),
    );
  const bundle = async (key: string) => (await fetchBundle(api, key, publicKey)).payload;

  async function entries(t: Tenant): Promise<Entry[]> {
    const res = await api.app.request("/v1/audit?limit=200", { headers: bearer(t.adminKey) });
    expect(res.status).toBe(200);
    return ListAuditResponseSchema.parse(await res.json()).entries.reverse() as Entry[];
  }
  async function opsChain(): Promise<OpsAuditEntry[]> {
    const res = await api.app.request("/v1/ops/audit?limit=200", { headers: bearer(OPS) });
    expect(res.status).toBe(200);
    return ListOpsAuditResponseSchema.parse(await res.json()).entries.reverse();
  }
  async function switches(t: Tenant) {
    const res = await api.app.request("/v1/switches", { headers: bearer(t.adminKey) });
    expect(res.status, await res.clone().text()).toBe(200);
    return SwitchesResponseSchema.parse(await res.json());
  }

  beforeAll(async () => {
    api = await makeTestApi({ now, opsToken: OPS, campaigns: service });
    publicKey = api.signer.publicKey;
    a = await tenant("Safe mode owner");
    b = await tenant("Safe mode stranger");
  });
  afterAll(async () => {
    expectNoKeyLogged(api);
    await api.close();
  });

  it("refuses a change without a reason (D-209): 400, and nothing changes", async () => {
    const before = await fetchBundle(api, a.shieldKey, publicKey);
    const audited = (await entries(a)).length;
    const refused = await expectProblem(await setSafeMode(a, "production", true), 400);
    expect(refused.type).toBe("https://antireverse.dev/problems/reason-required");
    clock.ms += 1_000;
    const after = await fetchBundle(api, a.shieldKey, publicKey);
    expect(after.etag).toBe(before.etag);
    expect(modes(after.payload)).toEqual(["enforce", "monitor", "enforce", "enforce"]);
    expect(after.payload).not.toHaveProperty("safe_mode");
    expect(await entries(a)).toHaveLength(audited);
    expect((await switches(a)).safe_mode.app_environments).toEqual([]);
    // A body that is not `{ on: boolean }` is refused too.
    await expectProblem(
      await api.app.request(path(a, "production"), put({ on: "yes" }, withReason(bearer(a.adminKey)))),
      400,
    );
  });

  it("thrown with a reason: that App Environment serves every Rule as Monitor, and only that one", async () => {
    const policyBefore = await bundle(a.shieldKey);
    clock.ms += 1_000;
    const at = now().toISOString();
    const res = await setSafeMode(a, "production", true, withReason());
    expect(res.status, await res.clone().text()).toBe(200);
    const body = AppSafeModeResponseSchema.parse(await res.json());
    expect(body).toMatchObject({
      app_id: a.appId,
      environment: "production",
      safe_mode: { app_id: a.appId, environment: "production", since: at, reason: TEST_REASON },
    });
    expect(body.safe_mode?.actor).toEqual({ kind: "admin_key", key_id: expect.stringMatching(/^key_/) });

    const served = await bundle(a.shieldKey);
    expect(modes(served)).toEqual(["monitor", "monitor", "monitor", "monitor"]);
    expect(served.safe_mode).toEqual({ scope: "app", since: at });
    // Same Policy version, issued later: Shield 0.1.0 applies it as a re-issue.
    expect(served.version).toBe(policyBefore.version);
    expect(Date.parse(served.issued_at)).toBeGreaterThan(Date.parse(policyBefore.issued_at));
    // Only that App Environment: its staging, and the other Organization, are served as stored.
    for (const key of [a.stagingKey, b.shieldKey, b.stagingKey]) {
      const other = await bundle(key);
      expect(other).not.toHaveProperty("safe_mode");
      expect(modes(other)[0]).toBe("enforce");
    }
  });

  it("the stored Policy is unchanged: same version, same modes, no new version in the history", async () => {
    const res = await api.app.request(`/v1/apps/${a.appId}/policies/production`, { headers: bearer(a.adminKey) });
    const { policy } = PolicyResponseSchema.parse(await res.json());
    expect(policy.version).toBe(1);
    expect(policy.rules.map((rule) => rule.mode)).toEqual(["enforce", "enforce", "enforce", "monitor"]);
    const versions = await api.app.request(`/v1/apps/${a.appId}/policies/production/versions`, {
      headers: bearer(a.adminKey),
    });
    expect(PolicyVersionsResponseSchema.parse(await versions.json()).versions).toHaveLength(1);
  });

  it("shows in GET /v1/switches of its own Organization only", async () => {
    const own = await switches(a);
    expect(own.safe_mode.app_environments).toEqual([
      expect.objectContaining({ app_id: a.appId, environment: "production", reason: TEST_REASON }),
    ]);
    expect((await switches(b)).safe_mode.app_environments).toEqual([]);
    // A Shield key reads no switches.
    await expectProblem(await api.app.request("/v1/switches", { headers: bearer(a.shieldKey) }), 403);
  });

  it("thrown again: nothing changes and nothing is written", async () => {
    const audited = (await entries(a)).length;
    const since = (await switches(a)).safe_mode.app_environments[0]?.since;
    clock.ms += 1_000;
    const res = await setSafeMode(a, "production", true, withReason());
    expect(res.status).toBe(200);
    expect(AppSafeModeResponseSchema.parse(await res.json()).safe_mode?.since).toBe(since);
    expect(await entries(a)).toHaveLength(audited);
  });

  it("another Organization's App, an unknown App or Environment: 404, and nothing changes", async () => {
    const audited = (await entries(b)).length;
    const theirs = await api.app.request(path(a, "staging"), put({ on: true }, withReason(bearer(b.adminKey))));
    await expectProblem(theirs, 404);
    await expectProblem(
      await api.app.request(path(b, "production", newId("app")), put({ on: true }, withReason(bearer(b.adminKey)))),
      404,
    );
    await expectProblem(await api.app.request(path(b, "qa"), put({ on: true }, withReason(bearer(b.adminKey)))), 404);
    await expectProblem(
      await api.app.request(path(b, "production", "not-an-app"), put({ on: true }, withReason(bearer(b.adminKey)))),
      404,
    );
    expect(await entries(b)).toHaveLength(audited);
    expect((await bundle(a.stagingKey)).safe_mode).toBeUndefined();
    expect((await switches(b)).safe_mode.app_environments).toEqual([]);
  });

  it("lifted with a reason: the stored modes are served again, same version, issued later", async () => {
    const thrown = await bundle(a.shieldKey);
    clock.ms += 1_000;
    const refused = await expectProblem(await setSafeMode(a, "production", false), 400);
    expect(refused.type).toBe("https://antireverse.dev/problems/reason-required");
    expect((await bundle(a.shieldKey)).safe_mode).toBeDefined();
    const res = await setSafeMode(a, "production", false, withReason());
    expect(res.status, await res.clone().text()).toBe(200);
    expect(AppSafeModeResponseSchema.parse(await res.json())).toEqual({
      app_id: a.appId,
      environment: "production",
      safe_mode: null,
    });
    const lifted = await bundle(a.shieldKey);
    expect(modes(lifted)).toEqual(["enforce", "monitor", "enforce", "enforce"]);
    expect(lifted).not.toHaveProperty("safe_mode");
    expect(lifted.version).toBe(thrown.version);
    expect(Date.parse(lifted.issued_at)).toBeGreaterThan(Date.parse(thrown.issued_at));
    expect((await switches(a)).safe_mode.app_environments).toEqual([]);
    // Lifted again: nothing to lift, nothing written.
    const audited = (await entries(a)).length;
    expect((await setSafeMode(a, "production", false, withReason())).status).toBe(200);
    expect(await entries(a)).toHaveLength(audited);
  });

  it("throw and lift each wrote one entry in the Organization's chain, with the reason; the other sees none", async () => {
    const mine = (await entries(a)).filter((entry) => entry.action.startsWith("app.safe_mode."));
    expect(mine).toEqual([
      expect.objectContaining({
        action: "app.safe_mode.enable",
        actor: { kind: "admin_key", key_id: expect.stringMatching(/^key_/) },
        app_id: a.appId,
        target: { kind: "app", id: a.appId },
        reason: TEST_REASON,
      }),
      expect.objectContaining({
        action: "app.safe_mode.disable",
        app_id: a.appId,
        target: { kind: "app", id: a.appId },
        reason: TEST_REASON,
      }),
    ]);
    for (const entry of mine) expect(entry.summary).toContain("production");
    expect((await entries(b)).some((entry) => entry.action.startsWith("app.safe_mode."))).toBe(false);
    // An admin key's switch is not an operator switch: the operator chain has nothing of it.
    expect((await opsChain()).some((entry) => entry.action.startsWith("app.safe_mode."))).toBe(false);
    const verified = await api.app.request("/v1/audit/verify", { headers: bearer(a.adminKey) });
    expect(AuditVerifyResponseSchema.parse(await verified.json()).verify.valid).toBe(true);
  });

  describe("the operator's switch", () => {
    it("needs the operator token and a reason; an unknown App is 404; none of them writes anything", async () => {
      const before = (await opsChain()).length;
      const audited = (await entries(b)).length;
      expect((await operator(b.appId, "production", "enable", { reason: OPERATOR_REASON }, "")).status).toBe(401);
      expect((await operator(b.appId, "production", "enable", { reason: OPERATOR_REASON }, b.adminKey)).status).toBe(
        401,
      );
      await expectProblem(await operator(b.appId, "production", "enable", {}), 400);
      await expectProblem(await operator(b.appId, "production", "enable", { reason: "  " }), 400);
      await expectProblem(await operator(newId("app"), "production", "enable", { reason: OPERATOR_REASON }), 404);
      await expectProblem(await operator("app_nope", "production", "enable", { reason: OPERATOR_REASON }), 404);
      await expectProblem(await operator(b.appId, "qa", "enable", { reason: OPERATOR_REASON }), 404);
      expect(await opsChain()).toHaveLength(before);
      expect(await entries(b)).toHaveLength(audited);
      expect((await bundle(b.shieldKey)).safe_mode).toBeUndefined();
    });

    it("thrown by the operator: served as Monitor; one entry in each chain, the operator as the actor", async () => {
      const before = (await opsChain()).length;
      const audited = (await entries(b)).length;
      clock.ms += 1_000;
      const at = now().toISOString();
      const res = await operator(b.appId, "production", "enable", { reason: OPERATOR_REASON });
      expect(res.status, await res.clone().text()).toBe(200);
      expect(AppSafeModeResponseSchema.parse(await res.json()).safe_mode).toEqual({
        app_id: b.appId,
        environment: "production",
        since: at,
        reason: OPERATOR_REASON,
        actor: { kind: "operator" },
        held_by: "operator",
      });
      const served = await bundle(b.shieldKey);
      expect(modes(served)).toEqual(["monitor", "monitor", "monitor", "monitor"]);
      expect(served.safe_mode).toEqual({ scope: "app", since: at });
      expect((await bundle(b.stagingKey)).safe_mode).toBeUndefined();
      expect((await bundle(a.shieldKey)).safe_mode).toBeUndefined();

      const added = (await opsChain()).slice(before);
      expect(added).toEqual([
        expect.objectContaining({
          action: "app.safe_mode.enable",
          organization_id: b.organizationId,
          app_id: b.appId,
          target: { kind: "app", id: `${b.appId}/production` },
          reason: OPERATOR_REASON,
        }),
      ]);
      const org = (await entries(b)).slice(audited);
      expect(org).toEqual([
        expect.objectContaining({
          action: "app.safe_mode.enable",
          actor: { kind: "operator" },
          app_id: b.appId,
          target: { kind: "app", id: b.appId },
          reason: OPERATOR_REASON,
        }),
      ]);
      expect((await switches(b)).safe_mode.app_environments).toEqual([
        expect.objectContaining({ app_id: b.appId, environment: "production", actor: { kind: "operator" } }),
      ]);
    });

    it("thrown again by the operator: one operator-chain entry (the operator acted), nothing in the Organization's", async () => {
      const before = (await opsChain()).length;
      const audited = (await entries(b)).length;
      const res = await operator(b.appId, "production", "enable", { reason: OPERATOR_REASON });
      expect(res.status).toBe(200);
      const added = (await opsChain()).slice(before);
      expect(added).toHaveLength(1);
      expect(added[0]).toMatchObject({ action: "app.safe_mode.enable" });
      expect(await entries(b)).toHaveLength(audited);
    });

    it("lifted by the operator: stored modes again; one entry in each chain; both chains verify", async () => {
      const before = (await opsChain()).length;
      const audited = (await entries(b)).length;
      clock.ms += 1_000;
      const res = await operator(b.appId, "production", "disable", { reason: "Platform change 42 rolled back" });
      expect(res.status, await res.clone().text()).toBe(200);
      expect(AppSafeModeResponseSchema.parse(await res.json()).safe_mode).toBeNull();
      expect(modes(await bundle(b.shieldKey))).toEqual(["enforce", "monitor", "enforce", "enforce"]);
      expect((await opsChain()).slice(before)).toEqual([
        expect.objectContaining({ action: "app.safe_mode.disable", reason: "Platform change 42 rolled back" }),
      ]);
      expect((await entries(b)).slice(audited)).toEqual([
        expect.objectContaining({ action: "app.safe_mode.disable", actor: { kind: "operator" } }),
      ]);
      const verified = await api.app.request("/v1/ops/audit/verify", { headers: bearer(OPS) });
      expect(OpsAuditVerifyResponseSchema.parse(await verified.json()).verify.valid).toBe(true);
      const org = await api.app.request("/v1/audit/verify", { headers: bearer(b.adminKey) });
      expect(AuditVerifyResponseSchema.parse(await org.json()).verify.valid).toBe(true);
    });
  });

  describe("Events recorded during safe mode (D-207)", () => {
    const send = async (key: string, ms: number) => {
      const event = shieldEvent(ms);
      const res = await api.app.request("/v1/events", json(batchOf([event]), bearer(key)));
      expect(res.status).toBe(202);
      return event.event_id;
    };
    const listed = async (t: Tenant) => {
      const res = await api.app.request(`/v1/apps/${t.appId}/events?limit=200`, { headers: bearer(t.adminKey) });
      expect(res.status).toBe(200);
      return ListEventsResponseSchema.parse(await res.json()).events;
    };

    it("read back marked when recorded inside an interval of their App Environment, unmarked otherwise", async () => {
      const t = await tenant("Safe mode events");
      clock.ms += 60_000;
      const outsideBefore = await send(t.shieldKey, clock.ms);
      clock.ms += 1_000;
      expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
      clock.ms += 1_000;
      const inside = await send(t.shieldKey, clock.ms);
      const otherEnvironment = await send(t.stagingKey, clock.ms);
      clock.ms += 1_000;
      expect((await setSafeMode(t, "production", false, withReason())).status).toBe(200);
      clock.ms += 1_000;
      const outsideAfter = await send(t.shieldKey, clock.ms);

      const events = await listed(t);
      const mark = (eventId: string) => events.find((event) => event.event_id === eventId)?.safe_mode;
      expect(mark(inside)).toBe(true);
      expect(mark(outsideBefore)).toBeUndefined();
      expect(mark(outsideAfter)).toBeUndefined();
      expect(mark(otherEnvironment)).toBeUndefined();
      expect(events.find((event) => event.event_id === outsideBefore)).not.toHaveProperty("safe_mode");
    });

    // Review finding R1 (step B): the live stream must mark an Event as the read-back does, by the Event's own `ts`
    // against [since, lifted_at) of its App Environment, not by when it was received.
    it("on the live stream, marked exactly as read back: by the earlier of the Event's ts and its receipt", async () => {
      const t = await tenant("Safe mode live");
      const live: StoredEvent[] = [];
      const off = api.bus.subscribe({ organizationId: t.organizationId, appId: t.appId }, (event) => live.push(event));
      try {
        clock.ms += 60_000;
        const before = clock.ms - 5_000;
        // Review P2: a Shield clock ahead, received before the throw with a ts inside the coming interval: unmarked,
        // live and read back, whatever happens later.
        const aheadBefore = await send(t.shieldKey, clock.ms + 1_500);
        clock.ms += 1;
        expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
        clock.ms += 1_000;
        const insideMs = clock.ms;
        // Received during safe mode: one recorded inside it, one recorded before the throw; another Environment.
        const inside = await send(t.shieldKey, insideMs);
        const earlier = await send(t.shieldKey, before);
        const otherEnvironment = await send(t.stagingKey, insideMs);
        // A Shield clock ahead: ts after the lift, but received inside safe mode.
        const aheadInside = await send(t.shieldKey, insideMs + 3_600_000);
        clock.ms += 1_000;
        expect((await setSafeMode(t, "production", false, withReason())).status).toBe(200);
        clock.ms += 1_000;
        // Received after the lift, but recorded inside the interval; and one recorded after it.
        const late = await send(t.shieldKey, insideMs + 1);
        const after = await send(t.shieldKey, clock.ms);

        const read = await listed(t);
        const expected = new Map([
          [inside, true],
          [earlier, undefined],
          [otherEnvironment, undefined],
          [late, true],
          [after, undefined],
          [aheadInside, true],
          [aheadBefore, undefined],
        ]);
        for (const [eventId, mark] of expected) {
          const streamed = live.find((event) => event.event_id === eventId);
          expect(streamed, eventId).toBeDefined();
          expect(streamed?.safe_mode, `live ${eventId}`).toBe(mark);
          expect(read.find((event) => event.event_id === eventId)?.safe_mode, `read ${eventId}`).toBe(mark);
          if (mark === undefined) expect(streamed).not.toHaveProperty("safe_mode");
        }
      } finally {
        off();
      }
    });

    it("throw, lift, throw in one millisecond: the second interval starts 1 ms later; an Event at the first ms is unmarked", async () => {
      const t = await tenant("Safe mode same millisecond");
      const live: StoredEvent[] = [];
      const off = api.bus.subscribe({ organizationId: t.organizationId, appId: t.appId }, (event) => live.push(event));
      try {
        clock.ms += 60_000;
        const at = clock.ms;
        expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
        expect((await setSafeMode(t, "production", false, withReason())).status).toBe(200);
        const again = await setSafeMode(t, "production", true, withReason());
        expect(AppSafeModeResponseSchema.parse(await again.json()).safe_mode?.since).toBe(
          new Date(at + 1).toISOString(),
        );
        const first = await send(t.shieldKey, at);
        clock.ms = at + 1;
        const second = await send(t.shieldKey, at + 1);
        const read = await listed(t);
        for (const [eventId, mark] of [
          [first, undefined],
          [second, true],
        ] as const) {
          expect(live.find((event) => event.event_id === eventId)?.safe_mode, `live ${eventId}`).toBe(mark);
          expect(read.find((event) => event.event_id === eventId)?.safe_mode, `read ${eventId}`).toBe(mark);
        }
        clock.ms += 1_000;
        expect((await setSafeMode(t, "production", false, withReason())).status).toBe(200);
      } finally {
        off();
      }
    });
  });

  // Review R3 (step B): the history behind the marks cannot be rewritten by the request role, and a lifted period is
  // final even for the owner.
  it("a safe-mode period is only ever lifted: the request role cannot rewrite or delete it; a lifted one is final", async () => {
    const t = await tenant("Safe mode history");
    clock.ms += 60_000;
    expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
    const asApp = (sql: string) =>
      api.db
        .tx({ organizationId: t.organizationId }, (q) => q.query(sql))
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await asApp("UPDATE safe_modes SET reason = 'x'")).not.toBe("ok");
    expect(await asApp("UPDATE safe_modes SET since = since - interval '1 day'")).not.toBe("ok");
    expect(await asApp("DELETE FROM safe_modes")).not.toBe("ok");
    // Review P1: a row is only ever added open, starting after every earlier interval of its App Environment and after
    // the receipt of every stored Event of it, so that adding one never changes the mark of an Event already stored.
    clock.ms += 1_000;
    const stored = shieldEvent(clock.ms - 30_000);
    expect((await api.app.request("/v1/events", json(batchOf([stored]), bearer(t.stagingKey)))).status).toBe(202);
    const insert = (since: number, lifted: number | null, environment = "staging") =>
      api.db
        .tx({ organizationId: t.organizationId }, (q) =>
          q.query(
            `INSERT INTO safe_modes (organization_id, app_id, environment, since, reason, actor_kind, held_by,
               lifted_at, lifted_reason, lifted_actor_kind)
             VALUES ($1, $2, $3, $4, 'forged', 'operator', 'operator', $5, $6, $7)`,
            [
              t.organizationId,
              t.appId,
              environment,
              new Date(since),
              lifted === null ? null : new Date(lifted),
              lifted === null ? null : "forged",
              lifted === null ? null : "operator",
            ],
          ),
        )
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    // Back-dated and already lifted, in an Environment with no interval yet: refused.
    expect(await insert(clock.ms - 3_600_000, clock.ms - 1_000)).toMatch(/safe mode/i);
    // Open, but not after the receipt of a stored Event of its App Environment: refused.
    expect(await insert(clock.ms - 40_000, null)).toMatch(/safe mode/i);
    expect(await insert(clock.ms, null)).toMatch(/safe mode/i);
    // Before the open interval's start in production (the open one also blocks it): refused.
    expect(await insert(clock.ms - 60_000, clock.ms - 30_000, "production")).toMatch(/safe mode/i);
    const listed = await api.app.request(`/v1/apps/${t.appId}/events?limit=200`, { headers: bearer(t.adminKey) });
    const read = ListEventsResponseSchema.parse(await listed.json()).events;
    expect(read.find((event) => event.event_id === stored.event_id)).not.toHaveProperty("safe_mode");
    // Open and after every receipt: what a throw writes. Taken back by the transaction's rollback below.
    const legitimate = await api.db
      .tx({ organizationId: t.organizationId }, async (q) => {
        await q.query(
          `INSERT INTO safe_modes (organization_id, app_id, environment, since, reason, actor_kind, held_by)
           VALUES ($1, $2, 'staging', $3, 'fine', 'operator', 'operator')`,
          [t.organizationId, t.appId, new Date(clock.ms + 1)],
        );
        throw new Error("rolled back");
      })
      .catch((error: Error) => error.message);
    expect(legitimate).toBe("rolled back");
    clock.ms += 1_000;
    expect((await setSafeMode(t, "production", false, withReason())).status).toBe(200);
    const asOwner = (sql: string) =>
      api.db
        .owner((q) => q.query(sql, [t.organizationId]))
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await asOwner("UPDATE safe_modes SET lifted_reason = 'y' WHERE organization_id = $1")).toMatch(/safe mode/i);
    expect(await asOwner("UPDATE safe_modes SET reason = 'y' WHERE organization_id = $1")).toMatch(/safe mode/i);
    expect(await asOwner("UPDATE safe_modes SET held_by = 'operator' WHERE organization_id = $1")).toMatch(
      /safe mode/i,
    );
  });

  // D-210 (the owner, 2026-12-09): a safe mode the operator holds is lifted by the operator only; one the admin key
  // holds by either. An operator throw over an admin-held safe mode makes the operator the holder (same period, same
  // `since`), recorded in both chains.
  describe("who holds it (D-210)", () => {
    let t: Tenant;
    beforeAll(async () => {
      t = await tenant("Safe mode holder");
    });
    const state = async (res: Response) => {
      expect(res.status, await res.clone().text()).toBe(200);
      return AppSafeModeResponseSchema.parse(await res.json()).safe_mode;
    };

    it("held by the operator: the admin key's lift is a 409 that writes nothing; its throw changes nothing", async () => {
      clock.ms += 1_000;
      expect(await state(await operator(t.appId, "production", "enable", { reason: OPERATOR_REASON }))).toMatchObject({
        actor: { kind: "operator" },
        held_by: "operator",
      });
      const audited = (await entries(t)).length;
      const chained = (await opsChain()).length;
      clock.ms += 1_000;
      const refused = await expectProblem(await setSafeMode(t, "production", false, withReason()), 409);
      expect(refused).toMatchObject({
        type: "https://antireverse.dev/problems/conflict",
        reason: "safe-mode-held-by-operator",
      });
      expect(modes(await bundle(t.shieldKey))).toEqual(["monitor", "monitor", "monitor", "monitor"]);
      // Thrown again by the admin key: answered as it is, held by the operator, nothing written.
      expect(await state(await setSafeMode(t, "production", true, withReason()))).toMatchObject({
        held_by: "operator",
      });
      expect(await entries(t)).toHaveLength(audited);
      expect(await opsChain()).toHaveLength(chained);
      expect((await switches(t)).safe_mode.app_environments).toEqual([
        expect.objectContaining({ environment: "production", held_by: "operator" }),
      ]);
      // The operator lifts it.
      clock.ms += 1_000;
      expect(await state(await operator(t.appId, "production", "disable", { reason: OPERATOR_REASON }))).toBeNull();
      expect((await switches(t)).safe_mode.app_environments).toEqual([]);
    });

    it("held by the admin key: the operator's throw makes the operator the holder, in both chains; then the admin cannot lift it", async () => {
      clock.ms += 1_000;
      const thrown = await state(await setSafeMode(t, "staging", true, withReason()));
      expect(thrown).toMatchObject({ actor: { kind: "admin_key" }, held_by: "admin_key" });
      const audited = (await entries(t)).length;
      const chained = (await opsChain()).length;
      clock.ms += 1_000;
      const taken = await state(await operator(t.appId, "staging", "enable", { reason: OPERATOR_REASON }));
      // The same period: who threw it and since when stay; the holder is now the operator.
      expect(taken).toEqual({ ...thrown, held_by: "operator" });
      expect((await entries(t)).slice(audited)).toEqual([
        expect.objectContaining({
          action: "app.safe_mode.enable",
          actor: { kind: "operator" },
          reason: OPERATOR_REASON,
        }),
      ]);
      expect((await opsChain()).slice(chained)).toEqual([
        expect.objectContaining({ action: "app.safe_mode.enable", organization_id: t.organizationId }),
      ]);
      const refused = await expectProblem(await setSafeMode(t, "staging", false, withReason()), 409);
      expect(refused.reason).toBe("safe-mode-held-by-operator");
      expect((await bundle(t.stagingKey)).safe_mode).toBeDefined();
      clock.ms += 1_000;
      expect(await state(await operator(t.appId, "staging", "disable", { reason: OPERATOR_REASON }))).toBeNull();
    });

    it("held by the admin key: the operator may lift it", async () => {
      clock.ms += 1_000;
      expect(await state(await setSafeMode(t, "production", true, withReason()))).toMatchObject({
        held_by: "admin_key",
      });
      clock.ms += 1_000;
      expect(await state(await operator(t.appId, "production", "disable", { reason: OPERATOR_REASON }))).toBeNull();
      expect((await bundle(t.shieldKey)).safe_mode).toBeUndefined();
      // And the admin key's own throw and lift, as before.
      clock.ms += 1_000;
      expect(await state(await setSafeMode(t, "production", true, withReason()))).toMatchObject({
        held_by: "admin_key",
      });
      clock.ms += 1_000;
      expect(await state(await setSafeMode(t, "production", false, withReason()))).toBeNull();
    });
  });

  // Review (step B) 3: a throw racing a lift. The throw found the open interval (so inserted nothing); the lift
  // committed before the throw read it again. Simulated in one transaction: the lift runs right after the throw's
  // first statement. The throw must answer, not fail.
  // A lift is never earlier than the receipt of an Event received during the interval, so that lifting never
  // unmarks an Event already stored; the lift's time is the later of the clock and 1 ms after the last such receipt.
  it("a lift never unmarks a stored Event: a back-dated lift is refused; a lift in the receipt's millisecond ends 1 ms later", async () => {
    const t = await tenant("Safe mode lift after receipts");
    clock.ms += 60_000;
    expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
    clock.ms += 1_000;
    const received = clock.ms;
    const event = shieldEvent(received);
    expect((await api.app.request("/v1/events", json(batchOf([event]), bearer(t.shieldKey)))).status).toBe(202);
    const lift = (at: number) =>
      api.db
        .tx({ organizationId: t.organizationId }, (q) =>
          q.query(
            `UPDATE safe_modes SET lifted_at = $3, lifted_reason = 'forged', lifted_actor_kind = 'operator'
             WHERE organization_id = $1 AND app_id = $2 AND environment = 'production' AND lifted_at IS NULL`,
            [t.organizationId, t.appId, new Date(at)],
          ),
        )
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await lift(received - 500)).toMatch(/safe mode/i);
    expect(await lift(received)).toMatch(/safe mode/i);
    // Lifted through the API in the same millisecond as the receipt: the interval ends 1 ms after it.
    const res = await setSafeMode(t, "production", false, withReason());
    expect(res.status, await res.clone().text()).toBe(200);
    const lifted = await api.db.owner((q) =>
      q.query<{ lifted_at: Date }>(
        "SELECT lifted_at FROM safe_modes WHERE organization_id = $1 AND app_id = $2 AND environment = 'production'",
        [t.organizationId, t.appId],
      ),
    );
    expect(lifted.rows[0]?.lifted_at.toISOString()).toBe(new Date(received + 1).toISOString());
    const listed = await api.app.request(`/v1/apps/${t.appId}/events?limit=200`, { headers: bearer(t.adminKey) });
    const read = ListEventsResponseSchema.parse(await listed.json()).events;
    expect(read.find((stored) => stored.event_id === event.event_id)?.safe_mode).toBe(true);
  });

  it("a throw that meets an interval lifted under it still answers", async () => {
    const t = await tenant("Safe mode race");
    clock.ms += 60_000;
    expect((await setSafeMode(t, "production", true, withReason())).status).toBe(200);
    clock.ms += 1_000;
    const scope = { organizationId: t.organizationId, appId: t.appId, environment: "production" as const };
    const outcome = await api.db.tx({ organizationId: t.organizationId }, async (q) => {
      let statements = 0;
      const racing: Queryable = {
        async query<R>(sql: string, params?: unknown[]) {
          const result = await q.query<R>(sql, params);
          statements += 1;
          if (statements === 1) {
            await q.query(
              `UPDATE safe_modes SET lifted_at = since, lifted_reason = 'raced', lifted_actor_kind = 'operator'
               WHERE organization_id = $1 AND app_id = $2 AND environment = 'production' AND lifted_at IS NULL`,
              [t.organizationId, t.appId],
            );
          }
          return result;
        },
      };
      return enableSafeMode(racing, scope, {
        at: now(),
        reason: "raced",
        actor: { kind: "admin_key", keyId: `key_${"0".repeat(24)}` },
      });
    });
    expect(outcome.state).toMatchObject({ app_id: t.appId, environment: "production", held_by: "admin_key" });
  });

  // Review (step B) 4: the definer function behind the operator's switch answers the operator only.
  it("the App's Organization is told to the operator's tenant-less transaction only", async () => {
    const lookup = (scope: { organizationId: string } | "none") => api.db.tx(scope, (q) => appOrganization(q, a.appId));
    expect(await lookup("none")).toBe(a.organizationId);
    expect(await lookup({ organizationId: b.organizationId })).toBeNull();
    expect(await lookup({ organizationId: a.organizationId })).toBeNull();
  });
});
