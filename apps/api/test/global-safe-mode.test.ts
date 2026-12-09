import {
  AuditVerifyResponseSchema,
  type BundlePayload,
  ListAuditResponseSchema,
  ListEventsResponseSchema,
  ListOpsAuditResponseSchema,
  type OpsAuditEntry,
  OpsAuditVerifyResponseSchema,
  OpsSafeModeStateSchema,
  type StoredEvent,
  SwitchesResponseSchema,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { OwnedDb } from "../src/db/db.ts";
import { insertKey } from "../src/stores/keys.ts";
import { registerSystemOrganization } from "../src/stores/system-organizations.ts";
import { createOpsFanout, type OpsFanout } from "../src/switches/fanout.ts";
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
  type TestApi,
  withReason,
} from "./helpers.ts";

// Slice 18i, step C: global safe mode (D-199 to D-201, D-205, D-207, D-209). The operator only
// (`POST /v1/ops/safe-mode/{enable,disable}`, `{ reason }`) puts every App Environment of every Organization in safe mode
// at once — the synthetic probe's Organization excepted (D-201). The effective state of an App Environment is its own
// App safe mode OR the global one; lifting one leaves the other. One operator-chain entry in the switch's transaction;
// one `platform.safe_mode.*` entry in each affected Organization's chain, written after the switch commits through an
// outbox that a restart completes without duplicates.

const T0 = Date.parse("2026-12-09T10:00:00.000Z");
const OPS = "ops-token-for-global-safe-mode-0001";
const REASON = "Platform release 7 blocks real users everywhere";
const LIFT = "Platform release 7 rolled back";

const ADMIN = { name: "Admin", path: "/api/admin/**", mode: "enforce" };
const SIGNED = {
  name: "Signed export",
  path: "/api/export",
  methods: ["POST"],
  mode: "enforce",
  requires: "signature",
};
const WATCHED = { name: "Watch", path: "/api/watch", mode: "monitor" };

interface Tenant {
  organizationId: string;
  adminKey: string;
  appId: string;
  shieldKey: string;
  stagingKey: string;
}

interface Entry {
  action: string;
  actor: { kind: string };
  target: { kind: string; id: string };
  reason?: string;
  summary: string;
  request_id: string;
}

function modes(payload: BundlePayload): string[] {
  return [...payload.rules, ...(payload.signature_rules ?? []), ...(payload.limit_rules ?? [])].map(
    (rule) => rule.mode,
  );
}

describe("global safe mode (slice 18i, step C)", () => {
  let api: TestApi;
  let publicKey: string;
  let fanout: OpsFanout;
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
  /** The synthetic probe's Organization (D-201): exempt. */
  let probe: Tenant;

  async function tenant(name: string): Promise<Tenant> {
    const organization = await createOrganization(api, name);
    const created = await createAppFor(api, organization.admin_key.key, { name: "Shop", environment: "production" });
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
    await publishPolicy(api, t.adminKey, t.appId, "production", [ADMIN, SIGNED, WATCHED]);
    await publishPolicy(api, t.adminKey, t.appId, "staging", [ADMIN]);
    return t;
  }

  const global = (verb: "enable" | "disable", body: unknown, token = OPS) =>
    api.app.request(`/v1/ops/safe-mode/${verb}`, json(body, token === "" ? {} : bearer(token)));
  const bundle = async (key: string) => (await fetchBundle(api, key, publicKey)).payload;
  const setAppSafeMode = (t: Tenant, on: boolean) =>
    api.app.request(
      `/v1/apps/${t.appId}/environments/production/safe-mode`,
      put({ on }, withReason(bearer(t.adminKey))),
    );

  async function entries(t: Tenant): Promise<Entry[]> {
    const res = await api.app.request("/v1/audit?limit=200", { headers: bearer(t.adminKey) });
    expect(res.status).toBe(200);
    return ListAuditResponseSchema.parse(await res.json()).entries.reverse() as Entry[];
  }
  const platformEntries = async (t: Tenant) =>
    (await entries(t)).filter((entry) => entry.action.startsWith("platform.safe_mode."));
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
  async function opsState() {
    const res = await api.app.request("/v1/ops/safe-mode", { headers: bearer(OPS) });
    expect(res.status, await res.clone().text()).toBe(200);
    return OpsSafeModeStateSchema.parse(await res.json());
  }

  beforeAll(async () => {
    const { openDb } = await import("../src/db/db.ts");
    const db = await openDb();
    // The fan-out the routes kick is held by the test: it runs when a test says so (a cut run, a restart).
    fanout = createOpsFanout({ db, now, batch: 1 });
    api = await makeTestApi({ db, now, opsToken: OPS, campaigns: service, opsFanout: { ...fanout, kick: () => {} } });
    publicKey = api.signer.publicKey;
    a = await tenant("Global owner");
    b = await tenant("Global neighbour");
    probe = await tenant("Synthetic probe");
    await (api.db as OwnedDb).owner((q) =>
      registerSystemOrganization(q, "probe", { organizationId: probe.organizationId, appId: probe.appId }, now()),
    );
  });
  afterAll(async () => {
    expectNoKeyLogged(api);
    await api.close();
  });

  it("is the operator's only: a tenant key or no token is 401, no reason 400; none of them changes or writes anything", async () => {
    const chain = (await opsChain()).length;
    expect((await global("enable", { reason: REASON }, "")).status).toBe(401);
    expect((await global("enable", { reason: REASON }, a.adminKey)).status).toBe(401);
    expect((await api.app.request("/v1/ops/safe-mode", { headers: bearer(a.adminKey) })).status).toBe(401);
    await expectProblem(await global("enable", {}), 400);
    await expectProblem(await global("enable", { reason: "   " }), 400);
    expect(await opsChain()).toHaveLength(chain);
    expect((await bundle(a.shieldKey)).safe_mode).toBeUndefined();
    expect((await switches(a)).safe_mode.global).toBeNull();
    expect(await opsState()).toEqual({ safe_mode: null, fanout_pending: 0, fanout_failures: 0 });
  });

  it("thrown: every App Environment of every Organization serves Monitor; the probe's Organization keeps enforcing", async () => {
    clock.ms += 1_000;
    const at = now().toISOString();
    const res = await global("enable", { reason: REASON });
    expect(res.status, await res.clone().text()).toBe(200);
    expect(OpsSafeModeStateSchema.parse(await res.json())).toEqual({
      safe_mode: { since: at, reason: REASON, actor: { kind: "operator" } },
      // Two Organizations to tell, the probe's not among them; nothing written to them yet.
      fanout_pending: 1,
      fanout_failures: 0,
    });
    for (const t of [a, b]) {
      const production = await bundle(t.shieldKey);
      expect(modes(production)).toEqual(["monitor", "monitor", "monitor"]);
      expect(production.safe_mode).toEqual({ scope: "global", since: at });
      const staging = await bundle(t.stagingKey);
      expect(modes(staging)).toEqual(["monitor"]);
      expect(staging.safe_mode).toEqual({ scope: "global", since: at });
      expect((await switches(t)).safe_mode.global).toEqual({
        since: at,
        reason: REASON,
        actor: { kind: "operator" },
      });
    }
    // D-201: the probe's Organization is exempt — its marked block keeps being enforced, SLO-06 keeps being measured.
    const exempt = await bundle(probe.shieldKey);
    expect(modes(exempt)).toEqual(["enforce", "monitor", "enforce"]);
    expect(exempt).not.toHaveProperty("safe_mode");
    expect((await switches(probe)).safe_mode.global).toBeNull();
    // One operator-chain entry, in the switch's transaction, with the reason.
    expect((await opsChain()).filter((entry) => entry.action.startsWith("platform.safe_mode."))).toEqual([
      expect.objectContaining({
        action: "platform.safe_mode.enable",
        target: { kind: "platform", id: "safe_mode" },
        reason: REASON,
      }),
    ]);
  });

  it("thrown again: nothing changes; the operator acted (one operator-chain entry), no Organization is told again", async () => {
    const chain = (await opsChain()).length;
    const before = await opsState();
    const res = await global("enable", { reason: REASON });
    expect(res.status).toBe(200);
    expect(OpsSafeModeStateSchema.parse(await res.json()).safe_mode?.since).toBe(before.safe_mode?.since);
    const added = (await opsChain()).slice(chain);
    expect(added).toEqual([expect.objectContaining({ action: "platform.safe_mode.enable" })]);
    expect(added[0]?.summary).toContain("already");
    expect((await opsState()).fanout_pending).toBe(1);
  });

  it("fan-out cut after its first batch completes after a restart: one entry per Organization, none twice, none for the probe", async () => {
    // The first run is cut after one batch (one Organization).
    const first = await fanout.run({ maxBatches: 1 });
    expect(first.written).toBe(1);
    const told = [(await platformEntries(a)).length, (await platformEntries(b)).length].sort();
    expect(told).toEqual([0, 1]);
    expect((await opsState()).fanout_pending).toBe(1);
    // "Restart": a new fan-out over the same database finishes the work; a second run finds nothing to do.
    const restarted = createOpsFanout({ db: api.db, now, batch: 1 });
    expect((await restarted.run()).written).toBe(1);
    expect((await restarted.run()).written).toBe(0);
    expect((await opsState()).fanout_pending).toBe(0);
    const switchEntry = (await opsChain()).find((entry) => entry.action === "platform.safe_mode.enable");
    for (const t of [a, b]) {
      expect(await platformEntries(t)).toEqual([
        expect.objectContaining({
          action: "platform.safe_mode.enable",
          actor: { kind: "operator" },
          target: { kind: "organization", id: t.organizationId },
          reason: REASON,
          request_id: switchEntry?.request_id,
        }),
      ]);
    }
    expect(await platformEntries(probe)).toEqual([]);
  });

  it("App OR global: with both on the scope is `both` since the earlier; lifting global leaves the App's", async () => {
    clock.ms += 1_000;
    expect((await setAppSafeMode(a, true)).status).toBe(200);
    const appSince = now().toISOString();
    const globalSince = (await opsState()).safe_mode?.since;
    const both = await bundle(a.shieldKey);
    expect(both.safe_mode).toEqual({ scope: "both", since: globalSince });
    clock.ms += 1_000;
    const lifted = await global("disable", { reason: LIFT });
    expect(lifted.status, await lifted.clone().text()).toBe(200);
    expect(OpsSafeModeStateSchema.parse(await lifted.json())).toEqual({
      safe_mode: null,
      fanout_pending: 1,
      fanout_failures: 0,
    });
    const appOnly = await bundle(a.shieldKey);
    expect(modes(appOnly)).toEqual(["monitor", "monitor", "monitor"]);
    expect(appOnly.safe_mode).toEqual({ scope: "app", since: appSince });
    // The other Organization and the other Environment: back to the stored modes.
    expect(modes(await bundle(b.shieldKey))).toEqual(["enforce", "monitor", "enforce"]);
    expect(await bundle(a.stagingKey)).not.toHaveProperty("safe_mode");
    expect((await switches(a)).safe_mode.global).toBeNull();
  });

  it("App OR global, the other order: lifting the App's leaves global; lifting both serves the stored modes", async () => {
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    const globalSince = now().toISOString();
    clock.ms += 1_000;
    expect((await setAppSafeMode(a, false)).status).toBe(200);
    const globalOnly = await bundle(a.shieldKey);
    expect(modes(globalOnly)).toEqual(["monitor", "monitor", "monitor"]);
    expect(globalOnly.safe_mode).toEqual({ scope: "global", since: globalSince });
    clock.ms += 1_000;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    const stored = await bundle(a.shieldKey);
    expect(modes(stored)).toEqual(["enforce", "monitor", "enforce"]);
    expect(stored).not.toHaveProperty("safe_mode");
  });

  it("each affected Organization's chain gets one entry each way, in order; both kinds of chain verify", async () => {
    expect((await fanout.run()).written).toBeGreaterThan(0);
    expect((await opsState()).fanout_pending).toBe(0);
    for (const t of [a, b]) {
      expect((await platformEntries(t)).map((entry) => entry.action)).toEqual([
        "platform.safe_mode.enable",
        "platform.safe_mode.disable",
        "platform.safe_mode.enable",
        "platform.safe_mode.disable",
      ]);
      const lifts = (await platformEntries(t)).filter((entry) => entry.action === "platform.safe_mode.disable");
      for (const entry of lifts) expect(entry.reason).toBe(LIFT);
      const verified = await api.app.request("/v1/audit/verify", { headers: bearer(t.adminKey) });
      expect(AuditVerifyResponseSchema.parse(await verified.json()).verify.valid).toBe(true);
    }
    expect(await platformEntries(probe)).toEqual([]);
    const verified = await api.app.request("/v1/ops/audit/verify", { headers: bearer(OPS) });
    expect(OpsAuditVerifyResponseSchema.parse(await verified.json()).verify.valid).toBe(true);
  });

  it("lifted when not on: 200, nothing to lift; the operator's entry says so, no Organization is told", async () => {
    const chain = (await opsChain()).length;
    const res = await global("disable", { reason: LIFT });
    expect(res.status).toBe(200);
    const added = (await opsChain()).slice(chain);
    expect(added).toEqual([expect.objectContaining({ action: "platform.safe_mode.disable" })]);
    expect(added[0]?.summary).toContain("not in");
    expect((await opsState()).fanout_pending).toBe(0);
  });

  it("Events recorded during global safe mode read back marked; the probe's are not", async () => {
    const send = async (key: string) => {
      const event = shieldEvent(clock.ms);
      expect((await api.app.request("/v1/events", json(batchOf([event]), bearer(key)))).status).toBe(202);
      return event.event_id;
    };
    const listed = async (t: Tenant) => {
      const res = await api.app.request(`/v1/apps/${t.appId}/events?limit=200`, { headers: bearer(t.adminKey) });
      return ListEventsResponseSchema.parse(await res.json()).events;
    };
    clock.ms += 1_000;
    const before = await send(b.shieldKey);
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    clock.ms += 1_000;
    const inside = await send(b.stagingKey);
    const probeInside = await send(probe.shieldKey);
    clock.ms += 1_000;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    clock.ms += 1_000;
    const after = await send(b.shieldKey);
    const mark = (events: StoredEvent[], id: string) => events.find((event) => event.event_id === id)?.safe_mode;
    const read = await listed(b);
    expect(mark(read, inside)).toBe(true);
    expect(mark(read, before)).toBeUndefined();
    expect(mark(read, after)).toBeUndefined();
    expect(mark(await listed(probe), probeInside)).toBeUndefined();
    await fanout.run();
  });

  it("a global period is only ever lifted: the request role cannot reach it; the owner cannot back-date, rewrite or delete it", async () => {
    const asApp = (sql: string) =>
      api.db
        .tx("none", (q) => q.query(sql))
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await asApp("SELECT * FROM platform_safe_modes")).not.toBe("ok");
    expect(await asApp("SELECT * FROM ops_fanout")).not.toBe("ok");
    expect(await asApp("SELECT * FROM ops_fanout_targets")).not.toBe("ok");
    const asOwner = (sql: string, params: unknown[] = []) =>
      (api.db as OwnedDb)
        .owner((q) => q.query(sql, params))
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await asOwner("UPDATE platform_safe_modes SET reason = 'x'")).toMatch(/safe mode/i);
    expect(await asOwner("UPDATE platform_safe_modes SET lifted_reason = 'x'")).toMatch(/safe mode/i);
    expect(await asOwner("DELETE FROM platform_safe_modes")).toMatch(/safe mode/i);
    expect(await asOwner("TRUNCATE platform_safe_modes")).toMatch(/safe mode/i);
    // Back-dated (before an earlier period ended), or added already lifted: refused.
    expect(
      await asOwner("INSERT INTO platform_safe_modes (since, reason) VALUES ($1, 'forged')", [new Date(T0 - 60_000)]),
    ).toMatch(/safe mode/i);
    expect(
      await asOwner(
        "INSERT INTO platform_safe_modes (since, reason, lifted_at, lifted_reason) VALUES ($1, 'forged', $2, 'forged')",
        [new Date(clock.ms + 60_000), new Date(clock.ms + 120_000)],
      ),
    ).toMatch(/safe mode/i);
    // After every period but not after the receipt of every stored Event: refused (it would mark a stored Event).
    clock.ms += 1_000;
    const stored = shieldEvent(clock.ms);
    expect((await api.app.request("/v1/events", json(batchOf([stored]), bearer(a.shieldKey)))).status).toBe(202);
    expect(
      await asOwner("INSERT INTO platform_safe_modes (since, reason) VALUES ($1, 'forged')", [new Date(clock.ms)]),
    ).toMatch(/safe mode/i);
    // A lift that would end before the receipt of an Event stored during the period: refused.
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    const since = clock.ms;
    clock.ms += 1_000;
    const during = shieldEvent(clock.ms);
    expect((await api.app.request("/v1/events", json(batchOf([during]), bearer(a.shieldKey)))).status).toBe(202);
    expect(
      await asOwner("UPDATE platform_safe_modes SET lifted_at = $1, lifted_reason = 'early' WHERE lifted_at IS NULL", [
        new Date(since + 1),
      ]),
    ).toMatch(/safe mode/i);
    // The operator's lift at a clock behind that receipt ends 1 ms after it: the Event stays marked.
    clock.ms = since + 1;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    const res = await api.app.request(`/v1/apps/${a.appId}/events?limit=200`, { headers: bearer(a.adminKey) });
    const read = ListEventsResponseSchema.parse(await res.json()).events;
    expect(read.find((event) => event.event_id === during.event_id)?.safe_mode).toBe(true);
    expect(read.find((event) => event.event_id === stored.event_id)).not.toHaveProperty("safe_mode");
    clock.ms += 10_000;
    await fanout.run();
  });

  it("the fan-out's records cannot be claimed for another Organization", async () => {
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    const last = await (api.db as OwnedDb).owner(
      async (q) => (await q.query<{ id: string }>("SELECT max(id)::text AS id FROM ops_fanout")).rows[0]?.id,
    );
    expect(last).toBeDefined();
    // In Organization a's transaction, a claim for Organization b: refused by the function itself.
    const claimed = await api.db
      .tx({ organizationId: a.organizationId }, (q) =>
        q.query("SELECT ops_fanout_claim($1::bigint, $2, $3)", [last, b.organizationId, now()]),
      )
      .then(
        () => "ok",
        (error: Error) => error.message,
      );
    expect(claimed).toMatch(/fan-out/i);
    await fanout.run();
    expect((await platformEntries(b)).at(-1)?.action).toBe("platform.safe_mode.enable");
    clock.ms += 1_000;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    await fanout.run();
  });

  // Review L1: the switch and the fan-out's bookkeeping are the operator's, made without a tenant; an Organization's
  // transaction cannot call them (only the claim is made there, by design: it is tenant-bound).
  it("a tenant's transaction cannot throw, lift, add or complete a fan-out", async () => {
    const asTenant = (sql: string) =>
      api.db
        .tx({ organizationId: a.organizationId }, (q) => q.query(sql, [now()]))
        .then(
          () => "ok",
          (error: Error & { code?: string }) => error.code ?? error.message,
        );
    expect(await asTenant("SELECT * FROM platform_safe_mode_enable($1, 'forged')")).toBe("42501");
    expect(await asTenant("SELECT * FROM platform_safe_mode_disable($1, 'forged')")).toBe("42501");
    expect(
      await asTenant("SELECT ops_fanout_add('platform.safe_mode.enable', $1, 'forged', 'forged', gen_random_uuid())"),
    ).toBe("42501");
    expect(await asTenant("SELECT ops_fanout_complete($1)")).toBe("42501");
    expect((await opsState()).safe_mode).toBeNull();
  });

  // Review M2: an Organization created during global safe mode is in it from its first moment; its chain says so in
  // the creation's transaction, so its lift entry is never without a throw.
  it("an Organization created during global safe mode gets the throw's entry in its creation's transaction", async () => {
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    const since = now().toISOString();
    await fanout.run();
    clock.ms += 1_000;
    const late = await createOrganization(api, "Created during global safe mode");
    const res = await api.app.request("/v1/audit?limit=200", { headers: bearer(late.admin_key.key) });
    const chain = (ListAuditResponseSchema.parse(await res.json()).entries.reverse() as Entry[]).map((entry) => ({
      action: entry.action,
      actor: entry.actor.kind,
      reason: entry.reason,
      summary: entry.summary,
    }));
    expect(chain).toEqual([
      expect.objectContaining({ action: "organization.create" }),
      {
        action: "platform.safe_mode.enable",
        actor: "operator",
        reason: REASON,
        summary: expect.stringContaining(`created during global safe mode, in force since ${since}`),
      },
    ]);
    clock.ms += 1_000;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    await fanout.run();
    const after = await api.app.request("/v1/audit?limit=200", { headers: bearer(late.admin_key.key) });
    expect(
      (ListAuditResponseSchema.parse(await after.json()).entries.reverse() as Entry[])
        .map((entry) => entry.action)
        .filter((action) => action.startsWith("platform.")),
    ).toEqual(["platform.safe_mode.enable", "platform.safe_mode.disable"]);
  });

  // Review L3: on close the fan-out stops between batches; what is left is completed at the next start.
  it("a stopped fan-out ends its run between batches; the rest is left pending for the next start", async () => {
    clock.ms += 1_000;
    expect((await global("enable", { reason: REASON })).status).toBe(200);
    let stopping: OpsFanout | undefined;
    let claims = 0;
    const stopped = createOpsFanout({
      db: api.db,
      batch: 1,
      now: () => {
        claims++;
        // Stopped while its first target is written.
        if (claims === 1) stopping?.stop();
        return now();
      },
    });
    stopping = stopped;
    expect((await stopped.run()).written).toBe(1);
    expect((await opsState()).fanout_pending).toBe(1);
    // Stopped: a kick or a run does nothing more.
    stopped.kick();
    await stopped.flush();
    expect((await stopped.run()).written).toBe(0);
    // Three Organizations to tell (a, b and the one created above); the stopped run told one.
    expect((await fanout.run()).written).toBe(2);
    expect((await opsState()).fanout_pending).toBe(0);
    clock.ms += 1_000;
    expect((await global("disable", { reason: LIFT })).status).toBe(200);
    await fanout.run();
  });

  // Review L4: one Organization whose entry cannot be written does not hold back the others: it is skipped and logged,
  // its later targets too (its chain keeps the switches' order), and counted where `fanout_pending` is shown; the next
  // run tries it again.
  it("a failing Organization is skipped, logged and counted; the others are told; it is told once it can be", async () => {
    const owner = (sql: string) => (api.db as OwnedDb).owner((q) => q.query(sql));
    await owner(`CREATE FUNCTION test_refuse_audit() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.organization_id = '${a.organizationId}' AND NEW.action LIKE 'platform.%' THEN
          RAISE EXCEPTION 'refused by the test';
        END IF;
        RETURN NEW;
      END $$`);
    await owner(
      "CREATE TRIGGER test_refuse_audit BEFORE INSERT ON audit_entries FOR EACH ROW EXECUTE FUNCTION test_refuse_audit()",
    );
    const lines: string[] = [];
    const logger = { info: (line: string) => void lines.push(line), warn: (line: string) => void lines.push(line) };
    const failing = createOpsFanout({ db: api.db, now, batch: 1, logger });
    const before = { a: (await platformEntries(a)).length, b: (await platformEntries(b)).length };
    try {
      clock.ms += 1_000;
      expect((await global("enable", { reason: REASON })).status).toBe(200);
      clock.ms += 1_000;
      expect((await global("disable", { reason: LIFT })).status).toBe(200);
      const result = await failing.run();
      // Two switches, three Organizations: a's throw fails, its lift waits; b and the late one get both.
      expect(result).toMatchObject({ written: 4, failed: 1, complete: false });
      expect((await platformEntries(b)).length).toBe(before.b + 2);
      expect((await platformEntries(a)).length).toBe(before.a);
      expect(lines.filter((line) => line.startsWith("ops fanout target failed"))).toEqual([
        expect.stringContaining(`organization=${a.organizationId}`),
      ]);
      expect(await opsState()).toMatchObject({ fanout_pending: 2, fanout_failures: 1 });
    } finally {
      await owner("DROP TRIGGER test_refuse_audit ON audit_entries");
      await owner("DROP FUNCTION test_refuse_audit()");
    }
    expect((await failing.run()).written).toBe(2);
    expect((await platformEntries(a)).slice(-2).map((entry) => entry.action)).toEqual([
      "platform.safe_mode.enable",
      "platform.safe_mode.disable",
    ]);
    expect(await opsState()).toMatchObject({ fanout_pending: 0, fanout_failures: 0 });
  });
});
