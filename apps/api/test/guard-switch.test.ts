import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AppGuardSwitchResponseSchema,
  AttestResponseSchema,
  type BundlePayload,
  ChallengeResponseSchema,
  GUARD_CONFIG_LIFETIME_S,
  GuardConfigKeyResponseSchema,
  GuardConfigSchema,
  guardConfigMessage,
  ListAuditResponseSchema,
  ListOpsAuditResponseSchema,
  type OpsAuditEntry,
  OpsGuardStateSchema,
  SwitchesResponseSchema,
} from "@antireverse/protocol";
import { jwkThumbprint, newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { OwnedDb } from "../src/db/db.ts";
import type { IntegrityRecorder, IntegrityRequest } from "../src/detect/integrity.ts";
import { GUARD_CONFIG_KEY_FILE, KEY_FILES } from "../src/key-files.ts";
import { startApi } from "../src/server.ts";
import { createSigner } from "../src/signer.ts";
import { createSloService } from "../src/slo/service.ts";
import { registerSystemOrganization } from "../src/stores/system-organizations.ts";
import { createOpsFanout, type OpsFanout } from "../src/switches/fanout.ts";
import {
  bearer,
  captureLogger,
  createAppFor,
  createOrganization,
  expectNoKeyLogged,
  expectProblem,
  fetchBundle,
  json,
  makeTestApi,
  publishPolicy,
  put,
  type TestApi,
  verifySignature,
  withReason,
} from "./helpers.ts";

// Slice 18i, step D (D-202 to D-205, D-209): the Guard kill switch, API side. Per App (admin key, or the operator) and
// global (the operator), levels `on`, `integrity_off`, `off`; the App's effective level is the stricter of the two.
// - The challenge answers the effective level as a configuration signed by a key of its own purpose (D-204), over the
//   domain-separated exact text: what Guard 0.2.0 applies (step E).
// - Guard 0.1.0 reads no configuration: while the App is `off` the API refuses `POST /v1/attest` with 403
//   `guard-disabled`, so it holds no token once its current one ends; under `integrity_off` the API drops the
//   integrity report of an attestation (the token is still issued).
// - While the App is `off` its bundles serve every signature Rule in Monitor: no request is blocked for lack of a
//   token or a signature.
// - Audit as safe mode: one `guard.switch.update` entry per change in the Organization's chain; every operator request
//   in the operator chain; the global level fanned out to every affected Organization (`platform.guard.update`), the
//   probe's Organization exempt (as D-201).

const T0 = Date.parse("2026-12-09T12:00:00.000Z");
const OPS = "ops-token-for-the-guard-kill-switch-01";
const REASON = "Guard release breaks checkout";
const DEVICE = "AAECAwQFBgcICQoLDA0ODw";

const ADMIN = { name: "Admin", path: "/api/admin/**", mode: "enforce" };
const SIGNED = {
  name: "Signed export",
  path: "/api/export",
  methods: ["POST"],
  mode: "enforce",
  requires: "signature",
};

function sessionJwk(): { kty: "EC"; crv: "P-256"; x: string; y: string } {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x, y } = publicKey.export({ format: "jwk" });
  if (typeof x !== "string" || typeof y !== "string") throw new Error("No coordinates.");
  return { kty: "EC", crv: "P-256", x, y };
}
const JWK = sessionJwk();
const JKT = jwkThumbprint(JWK);
const REPORT = { build: newId("bld"), files: [{ i: 0, h: `${"A".repeat(42)}A` }], skipped: 0 };

interface Tenant {
  organizationId: string;
  adminKey: string;
  appId: string;
  shieldKey: string;
}

interface Entry {
  action: string;
  actor: { kind: string };
  target: { kind: string; id: string };
  reason?: string;
  summary: string;
}

const signatureModes = (payload: BundlePayload) => (payload.signature_rules ?? []).map((rule) => rule.mode);
const plainModes = (payload: BundlePayload) => payload.rules.map((rule) => rule.mode);

describe("the Guard kill switch, API side (slice 18i, step D)", () => {
  let api: TestApi;
  let fanout: OpsFanout;
  const guardKey = createSigner();
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  const reports: IntegrityRequest[] = [];
  /** Every SLO event the request middleware recorded (review M1: a turned-off Guard is not an outage). */
  const sloEvents: { slo: string; good: boolean }[] = [];
  const sloRecorder = {
    record: (slo: string, good: boolean) => sloEvents.push({ slo, good }),
    flush: async () => {},
    pending: () => 0,
  };
  const integrity = {
    report: (request: IntegrityRequest) => reports.push(request),
    buildRegistered: () => {},
    flush: async () => {},
    trackedBuilds: () => 0,
    forget: () => {},
  } as unknown as IntegrityRecorder;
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
  let probe: Tenant;
  let addresses = 0;
  /** A fresh caller address in its own /24: no test spends another's prefix budget. */
  const address = () => `198.${51 + Math.floor(++addresses / 250)}.${addresses % 250}.9`;

  async function tenant(name: string): Promise<Tenant> {
    const organization = await createOrganization(api, name);
    const created = await createAppFor(api, organization.admin_key.key, { name: "Shop", environment: "production" });
    const t = {
      organizationId: organization.organization.id,
      adminKey: organization.admin_key.key,
      appId: created.app.id,
      shieldKey: created.shield_key.key,
    };
    await publishPolicy(api, t.adminKey, t.appId, "production", [ADMIN, SIGNED]);
    return t;
  }

  const post = (path: string, body: unknown, from = address()) =>
    api.app.request(path, {
      method: "POST",
      headers: { "content-type": "application/json", "x-test-address": from },
      body: JSON.stringify(body),
    });

  /**
   * A challenge as Guard 0.2.0 asks for it (with a fresh `config_nonce`, D-213): the nonce and the configuration,
   * verified with the published key, parsed and checked to name that value.
   */
  async function challenge(appId: string, from = address()) {
    const configNonce = randomBytes(16).toString("base64url");
    const res = await post("/v1/attest/challenge", { app_id: appId, config_nonce: configNonce }, from);
    expect(res.status, await res.clone().text()).toBe(200);
    const body = ChallengeResponseSchema.parse(await res.json());
    if (body.config === undefined) throw new Error("The challenge carries no configuration.");
    expect(body.config.key_id).toBe(guardKey.keyId);
    expect(verifySignature(guardKey.publicKey, guardConfigMessage(body.config.payload), body.config.signature)).toBe(
      true,
    );
    const config = GuardConfigSchema.parse(JSON.parse(body.config.payload));
    expect(config.config_nonce).toBe(configNonce);
    return { nonce: body.nonce, config };
  }

  const level = async (t: Tenant) => (await challenge(t.appId)).config.level;

  /** A whole handshake as Guard 0.1.0 makes it (it reads only the nonce), with an integrity report. */
  async function attest(t: Tenant): Promise<Response> {
    const from = address();
    const { nonce } = await challenge(t.appId, from);
    return post(
      "/v1/attest",
      { app_id: t.appId, nonce, device: DEVICE, signals: [], cnf: { jkt: JKT, jwk: JWK }, integrity: REPORT },
      from,
    );
  }

  const bundle = async (t: Tenant) => (await fetchBundle(api, t.shieldKey, api.signer.publicKey)).payload;
  const setLevel = (t: Tenant, value: string, headers = withReason(bearer(t.adminKey))) =>
    api.app.request(`/v1/apps/${t.appId}/guard-switch`, put({ level: value }, headers));
  const opsApp = (appId: string, body: unknown, token = OPS) =>
    api.app.request(`/v1/ops/guard/apps/${appId}`, json(body, token === "" ? {} : bearer(token)));
  const opsGlobal = (body: unknown, token = OPS) =>
    api.app.request("/v1/ops/guard", json(body, token === "" ? {} : bearer(token)));

  async function entries(t: Tenant): Promise<Entry[]> {
    const res = await api.app.request("/v1/audit?limit=200", { headers: bearer(t.adminKey) });
    expect(res.status).toBe(200);
    return ListAuditResponseSchema.parse(await res.json()).entries.reverse() as Entry[];
  }
  const guardEntries = async (t: Tenant) =>
    (await entries(t)).filter(
      (entry) => entry.action === "guard.switch.update" || entry.action.startsWith("platform.guard"),
    );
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
    const res = await api.app.request("/v1/ops/guard", { headers: bearer(OPS) });
    expect(res.status, await res.clone().text()).toBe(200);
    return OpsGuardStateSchema.parse(await res.json());
  }

  beforeAll(async () => {
    const { openDb } = await import("../src/db/db.ts");
    const db = await openDb();
    fanout = createOpsFanout({ db, now, batch: 1 });
    api = await makeTestApi({
      db,
      now,
      opsToken: OPS,
      campaigns: service,
      opsFanout: { ...fanout, kick: () => {} },
      guardConfigSigner: guardKey,
      integrity,
      clientAddress: (c) => c.req.header("x-test-address"),
      slo: createSloService({ db, now, recorder: sloRecorder }),
    });
    a = await tenant("Guard owner");
    b = await tenant("Guard neighbour");
    probe = await tenant("Synthetic probe");
    await (api.db as OwnedDb).owner((q) =>
      registerSystemOrganization(q, "probe", { organizationId: probe.organizationId, appId: probe.appId }, now()),
    );
  });
  afterAll(async () => {
    expectNoKeyLogged(api);
    await api.close();
  });

  it("publishes the Guard configuration key: its own key, not the Policy signing key", async () => {
    const res = await api.app.request("/v1/guard-config-key");
    expect(res.status).toBe(200);
    expect(GuardConfigKeyResponseSchema.parse(await res.json())).toEqual({
      key_id: guardKey.keyId,
      algorithm: "Ed25519",
      public_key: guardKey.publicKey,
    });
    expect(guardKey.publicKey).not.toBe(api.signer.publicKey);
  });

  it("the challenge carries the App's signed configuration: on, for that App, valid ten minutes", async () => {
    clock.ms = T0 + 1_000;
    const { config } = await challenge(a.appId);
    expect(config).toEqual({
      format: 1,
      app_id: a.appId,
      config_nonce: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
      level: "on",
      issued_at: new Date(T0 + 1_000).toISOString(),
      not_after: new Date(T0 + 1_000 + GUARD_CONFIG_LIFETIME_S * 1_000).toISOString(),
    });
    // Not a bundle signature: the Policy key does not verify it.
    const res = await post("/v1/attest/challenge", { app_id: a.appId, config_nonce: "AAAAAAAAAAAAAAAAAAAAAA" });
    const signed = ChallengeResponseSchema.parse(await res.json()).config;
    expect(
      verifySignature(api.signer.publicKey, guardConfigMessage(signed?.payload ?? ""), signed?.signature ?? ""),
    ).toBe(false);
    expect(verifySignature(guardKey.publicKey, signed?.payload ?? "", signed?.signature ?? "")).toBe(false);
    // An attestation succeeds and its integrity report reaches the recorder.
    const before = reports.length;
    const attested = await attest(a);
    expect(attested.status).toBe(200);
    AttestResponseSchema.parse(await attested.json());
    expect(reports.length).toBe(before + 1);
  });

  // D-213: a configuration answers the request that asked for it, and only a request that asks gets one.
  it("a challenge without config_nonce (Guard 0.1.0) gets its nonce and no configuration; a malformed one is refused", async () => {
    const plain = await post("/v1/attest/challenge", { app_id: a.appId });
    expect(plain.status).toBe(200);
    const body = ChallengeResponseSchema.parse(await plain.json());
    expect(body).not.toHaveProperty("config");
    expect(body.nonce).toMatch(/^[0-9a-f]{32}$/);
    await expectProblem(await post("/v1/attest/challenge", { app_id: a.appId, config_nonce: "short" }), 400);
    // Two requests, two values, two configurations: neither carries the other's.
    const [one, two] = [await challenge(a.appId), await challenge(a.appId)];
    expect(one.config.config_nonce).not.toBe(two.config.config_nonce);
  });

  it("the admin switch needs a reason, and another Organization's App is not found; neither changes anything", async () => {
    await expectProblem(await setLevel(a, "off", bearer(a.adminKey)), 400);
    expect((await setLevel(a, "off", withReason(bearer(b.adminKey)))).status).toBe(404);
    await expectProblem(await setLevel(a, "sideways"), 400);
    expect(await level(a)).toBe("on");
    expect(await guardEntries(a)).toEqual([]);
    expect(await guardEntries(b)).toEqual([]);
  });

  it("off: the configuration says so, POST /v1/attest answers 403 guard-disabled, signature Rules only observe", async () => {
    clock.ms = T0 + 60_000;
    const res = await setLevel(a, "off");
    expect(res.status, await res.clone().text()).toBe(200);
    const body = AppGuardSwitchResponseSchema.parse(await res.json());
    expect(body.guard_switch).toMatchObject({
      app_id: a.appId,
      level: "off",
      reason: "Test change",
      held_by: "admin_key",
    });
    expect(await level(a)).toBe("off");
    expect(await level(b)).toBe("on");

    const badBefore = sloEvents.filter((event) => event.slo === "SLO-01" && !event.good).length;
    const seenBefore = sloEvents.filter((event) => event.slo === "SLO-01").length;
    const refused = await attest(a);
    // The challenge is recorded (good); the refused attestation is a client error, not counted.
    expect(sloEvents.filter((event) => event.slo === "SLO-01").length).toBe(seenBefore + 1);
    // Review M1: a 4xx (403, as the other switched-off features), not a 5xx: SLO-01 counts no bad event for it, and
    // Guard 0.1.0 stops on any answer that is not `ok`.
    const problem = await expectProblem(refused, 403);
    expect(sloEvents.filter((event) => event.slo === "SLO-01" && !event.good)).toHaveLength(badBefore);
    expect(problem.type).toBe("https://antireverse.dev/problems/guard-disabled");
    expect(refused.headers.get("access-control-allow-origin")).toBe("*");
    expect((await attest(b)).status).toBe(200);

    const served = await bundle(a);
    expect(signatureModes(served)).toEqual(["monitor"]);
    expect(plainModes(served)).toEqual(["enforce"]);
    expect(signatureModes(await bundle(b))).toEqual(["enforce"]);

    const logged = await guardEntries(a);
    expect(logged).toHaveLength(1);
    expect(logged[0]).toMatchObject({
      action: "guard.switch.update",
      actor: { kind: "admin_key" },
      target: { kind: "app", id: a.appId },
      reason: "Test change",
    });
    expect(logged[0]?.summary).toMatch(/from on to off/);
    // The same level again changes nothing and writes nothing.
    expect((await setLevel(a, "off")).status).toBe(200);
    expect(await guardEntries(a)).toHaveLength(1);
    expect((await switches(a)).guard.apps).toEqual([body.guard_switch]);
    expect((await switches(b)).guard).toEqual({ global: null, apps: [] });
  });

  it("integrity_off: the token is issued, the integrity report is dropped, every Rule is served as stored", async () => {
    clock.ms = T0 + 120_000;
    expect((await setLevel(a, "integrity_off")).status).toBe(200);
    expect(await level(a)).toBe("integrity_off");
    const before = reports.length;
    const attested = await attest(a);
    expect(attested.status).toBe(200);
    expect(reports.length).toBe(before);
    expect(signatureModes(await bundle(a))).toEqual(["enforce"]);
    expect((await guardEntries(a)).at(-1)?.summary).toMatch(/from off to integrity_off/);
  });

  it("on again: reports reach the recorder, the switch is gone from the read, one entry per change", async () => {
    clock.ms = T0 + 180_000;
    const res = await setLevel(a, "on");
    expect(AppGuardSwitchResponseSchema.parse(await res.json()).guard_switch).toBeNull();
    const before = reports.length;
    expect((await attest(a)).status).toBe(200);
    expect(reports.length).toBe(before + 1);
    expect((await switches(a)).guard.apps).toEqual([]);
    expect((await guardEntries(a)).map((entry) => entry.summary.match(/from (\w+) to (\w+)/)?.slice(1))).toEqual([
      ["on", "off"],
      ["off", "integrity_off"],
      ["integrity_off", "on"],
    ]);
  });

  it("the operator's App switch: token and reason required; written in both chains; the admin key cannot change it", async () => {
    clock.ms = T0 + 240_000;
    const chain = (await opsChain()).length;
    expect((await opsApp(a.appId, { level: "off", reason: REASON }, "")).status).toBe(401);
    expect((await opsApp(a.appId, { level: "off", reason: REASON }, a.adminKey)).status).toBe(401);
    await expectProblem(await opsApp(a.appId, { level: "off" }), 400);
    expect((await opsApp(newId("app"), { level: "off", reason: REASON })).status).toBe(404);
    expect(await opsChain()).toHaveLength(chain);

    const res = await opsApp(a.appId, { level: "off", reason: REASON });
    expect(res.status, await res.clone().text()).toBe(200);
    expect(AppGuardSwitchResponseSchema.parse(await res.json()).guard_switch).toMatchObject({
      level: "off",
      actor: { kind: "operator" },
      held_by: "operator",
      reason: REASON,
    });
    expect(await level(a)).toBe("off");
    const ops = (await opsChain()).slice(chain);
    expect(ops).toHaveLength(1);
    expect(ops[0]).toMatchObject({
      action: "guard.switch.update",
      target: { kind: "app", id: a.appId },
      organization_id: a.organizationId,
      app_id: a.appId,
      reason: REASON,
    });
    expect((await guardEntries(a)).at(-1)).toMatchObject({
      action: "guard.switch.update",
      actor: { kind: "operator" },
      reason: REASON,
    });

    // The operator holds it (as D-210): the admin key's change is refused and writes nothing.
    const entriesBefore = (await guardEntries(a)).length;
    const held = await expectProblem(await setLevel(a, "on"), 409);
    expect(held.reason).toBe("guard-switch-held-by-operator");
    expect(await level(a)).toBe("off");
    expect(await guardEntries(a)).toHaveLength(entriesBefore);

    // The operator turns it on: one entry each; then the admin key may set it again.
    expect((await opsApp(a.appId, { level: "on", reason: "Fixed release out" })).status).toBe(200);
    expect(await level(a)).toBe("on");
    expect((await opsChain()).slice(chain)).toHaveLength(2);
    // Asked again: the operator chain records the request, the Organization's chain no change.
    const orgEntries = (await guardEntries(a)).length;
    expect((await opsApp(a.appId, { level: "on", reason: "Again" })).status).toBe(200);
    expect((await opsChain()).slice(chain)).toHaveLength(3);
    expect(await guardEntries(a)).toHaveLength(orgEntries);
    expect((await setLevel(a, "integrity_off")).status).toBe(200);
    expect((await setLevel(a, "on")).status).toBe(200);
  });

  // Review M2: while off, a 0.1.0 page retries on each use. Its attempts must not spend the App's minute (600), or
  // once Guard is on again the signature Rules enforce at once while every page gets 429 for up to a minute.
  it("attempts while off do not spend the App's minute: turned on again, the next handshake succeeds at once", async () => {
    clock.ms = T0 + 4_000_000;
    const c = await tenant("Guard retries");
    expect((await setLevel(c, "off")).status).toBe(200);
    for (let i = 0; i < 320; i++) {
      const from = address();
      const res = await post("/v1/attest/challenge", { app_id: c.appId }, from);
      expect(res.status).toBe(200);
      const { nonce } = ChallengeResponseSchema.parse(await res.json());
      const refused = await post(
        "/v1/attest",
        { app_id: c.appId, nonce, device: DEVICE, signals: [], cnf: { jkt: JKT, jwk: JWK } },
        from,
      );
      expect(refused.status).toBe(403);
    }
    expect((await setLevel(c, "on")).status).toBe(200);
    expect((await attest(c)).status).toBe(200);
  });

  // Review L1: the operator setting the level an admin key already set takes the hold (as D-210), written in both
  // chains; from then on the admin key cannot change it.
  it("the operator setting the admin key's level takes it over: held by the operator, in both chains", async () => {
    clock.ms = T0 + 4_100_000;
    const d = await tenant("Guard takeover");
    expect((await setLevel(d, "off")).status).toBe(200);
    const chain = (await opsChain()).length;
    const before = (await guardEntries(d)).length;
    const res = await opsApp(d.appId, { level: "off", reason: REASON });
    expect(res.status, await res.clone().text()).toBe(200);
    expect(AppGuardSwitchResponseSchema.parse(await res.json()).guard_switch).toMatchObject({
      level: "off",
      actor: { kind: "operator" },
      held_by: "operator",
      reason: REASON,
    });
    const ops = (await opsChain()).slice(chain);
    expect(ops).toHaveLength(1);
    expect(ops[0]?.summary).toMatch(/took over/i);
    const org = (await guardEntries(d)).slice(before);
    expect(org).toHaveLength(1);
    expect(org[0]).toMatchObject({ action: "guard.switch.update", actor: { kind: "operator" }, reason: REASON });
    expect(org[0]?.summary).toMatch(/took over/i);
    const held = await expectProblem(await setLevel(d, "on"), 409);
    expect(held.reason).toBe("guard-switch-held-by-operator");
    expect(await level(d)).toBe("off");
    // Asked again: the operator holds it already, so the Organization's chain gets nothing more.
    expect((await opsApp(d.appId, { level: "off", reason: "Again" })).status).toBe(200);
    expect(await guardEntries(d)).toHaveLength(before + 1);
    expect((await opsApp(d.appId, { level: "on", reason: "Done" })).status).toBe(200);
  });

  it("global: the operator's only; every App but the probe's takes the stricter level; fanned out once each way", async () => {
    clock.ms = T0 + 300_000;
    const chain = (await opsChain()).length;
    expect((await opsGlobal({ level: "off", reason: REASON }, a.adminKey)).status).toBe(401);
    await expectProblem(await opsGlobal({ level: "off" }), 400);
    expect(await opsChain()).toHaveLength(chain);
    expect(await opsState()).toEqual({ guard: null, fanout_pending: 0, fanout_failures: 0 });

    // b's own switch is integrity_off; global integrity_off then off.
    expect((await setLevel(b, "integrity_off")).status).toBe(200);
    const thrown = await opsGlobal({ level: "integrity_off", reason: REASON });
    expect(thrown.status, await thrown.clone().text()).toBe(200);
    expect(OpsGuardStateSchema.parse(await thrown.json())).toMatchObject({
      guard: { level: "integrity_off", reason: REASON, actor: { kind: "operator" } },
      fanout_pending: 1,
    });
    expect(await level(a)).toBe("integrity_off");
    expect(await level(probe)).toBe("on");
    expect((await opsGlobal({ level: "off", reason: REASON })).status).toBe(200);
    expect(await level(a)).toBe("off");
    expect(await level(b)).toBe("off");
    expect(await level(probe)).toBe("on");
    expect((await attest(a)).status).toBe(403);
    expect((await attest(probe)).status).toBe(200);
    expect(signatureModes(await bundle(a))).toEqual(["monitor"]);
    expect(signatureModes(await bundle(probe))).toEqual(["enforce"]);
    expect((await switches(a)).guard.global).toMatchObject({ level: "off", reason: REASON });
    expect((await switches(probe)).guard.global).toBeNull();

    // Fanned out: one entry per change in a's and b's chains, none in the probe's.
    expect((await opsState()).fanout_pending).toBe(2);
    await fanout.run();
    expect((await opsState()).fanout_pending).toBe(0);
    for (const t of [a, b]) {
      const platform = (await guardEntries(t)).filter((entry) => entry.action === "platform.guard.update");
      expect(platform.map((entry) => entry.summary.match(/from (\w+) to (\w+)/)?.slice(1))).toEqual([
        ["on", "integrity_off"],
        ["integrity_off", "off"],
      ]);
      expect(platform[0]).toMatchObject({ actor: { kind: "operator" }, reason: REASON });
    }
    expect((await guardEntries(probe)).filter((entry) => entry.action === "platform.guard.update")).toEqual([]);
    expect(
      (await opsChain())
        .slice(chain)
        .map((entry) => [entry.action, entry.target])
        .filter(([action]) => action === "platform.guard.update"),
    ).toEqual([
      ["platform.guard.update", { kind: "platform", id: "guard" }],
      ["platform.guard.update", { kind: "platform", id: "guard" }],
    ]);

    // An Organization created now is told in its first entries that Guard is off for it.
    const late = await createOrganization(api, "Late arrival");
    const res = await api.app.request("/v1/audit?limit=20", { headers: bearer(late.admin_key.key) });
    const lateEntries = ListAuditResponseSchema.parse(await res.json()).entries.map((entry) => entry.action);
    expect(lateEntries).toContain("platform.guard.update");

    // Lifted: b keeps its own integrity_off; a is on.
    expect((await opsGlobal({ level: "on", reason: "Fixed release out" })).status).toBe(200);
    expect(await level(a)).toBe("on");
    expect(await level(b)).toBe("integrity_off");
    expect((await opsState()).guard).toBeNull();
    await fanout.run();
    expect((await guardEntries(a)).filter((entry) => entry.action === "platform.guard.update").at(-1)?.summary).toMatch(
      /from off to on/,
    );
    expect((await setLevel(b, "on")).status).toBe(200);
  });

  it("the request role cannot read or write the global level, nor another Organization's App level", async () => {
    const asApp = (sql: string, organizationId: string | "none" = "none") =>
      api.db
        .tx(organizationId === "none" ? "none" : { organizationId }, (q) => q.query(sql))
        .then(
          () => "ok",
          (error: Error) => error.message,
        );
    expect(await asApp("SELECT * FROM platform_guard_switch")).not.toBe("ok");
    expect(await asApp("UPDATE platform_guard_switch SET level = 'off'")).not.toBe("ok");
    await (api.db as OwnedDb).owner((q) =>
      q.query("UPDATE guard_switches SET level = level WHERE organization_id = $1", [a.organizationId]),
    );
    const seen = await api.db.tx({ organizationId: b.organizationId }, (q) =>
      q.query<{ n: number }>("SELECT count(*)::int AS n FROM guard_switches WHERE organization_id = $1", [
        a.organizationId,
      ]),
    );
    expect(seen.rows[0]?.n).toBe(0);
  });
});

describe("the Guard configuration key file (D-204)", () => {
  it("is a key file of its own beside the data directory: created 0600, kept across a restart, published", async () => {
    // L-009: a directory this test made; nothing else is ever named.
    const root = mkdtempSync(join(tmpdir(), "ar-api-guard-key-"));
    try {
      expect(KEY_FILES).toContain(GUARD_CONFIG_KEY_FILE);
      expect(GUARD_CONFIG_KEY_FILE).toBe("guard-config-key.json");
      const dataDir = join(root, "api", "pg");
      const options = { dataDir, smtp: null, logger: captureLogger(), probes: { enabled: false } } as const;
      const first = await startApi(options);
      let published: string;
      try {
        const file = join(root, "api", GUARD_CONFIG_KEY_FILE);
        expect(statSync(file).mode & 0o777).toBe(0o600);
        const res = await fetch(`${first.url}/v1/guard-config-key`);
        published = GuardConfigKeyResponseSchema.parse(await res.json()).public_key;
        expect(JSON.parse(readFileSync(file, "utf8")).public_key).toBe(published);
        const signing = (await (await fetch(`${first.url}/v1/signing-key`)).json()) as { public_key: string };
        expect(signing.public_key).not.toBe(published);
      } finally {
        await first.close();
      }
      const second = await startApi(options);
      try {
        const res = await fetch(`${second.url}/v1/guard-config-key`);
        expect(GuardConfigKeyResponseSchema.parse(await res.json()).public_key).toBe(published);
      } finally {
        await second.close();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
