import { ORGANIZATION_HEADER, SessionResponseSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { FIXTURE_PATCH_CATALOG } from "./fixtures/patch-catalog.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";

// Slice 24b2: the step-up gate on the rest of the sensitive acts of a signed-in member: the App safe-mode switch, the
// Guard switch, a Policy publish or rollback that promotes a Rule to enforce, and starting a Campaign. An admin key is
// a machine credential and is not asked; a Policy edit that promotes nothing is not asked either.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

function recordingSink(): CodeSink & { codeFor(address: string): string } {
  const mailed: { address: string; code: string }[] = [];
  return {
    send(address, code) {
      mailed.push({ address, code });
    },
    codeFor(address) {
      const last = mailed.filter((mail) => mail.address === address).at(-1);
      if (last === undefined) throw new Error(`No code was mailed to ${address}.`);
      return last.code;
    },
  };
}

const as = (token: string, organizationId: string, reason = true): Record<string, string> =>
  reason
    ? withReason({ ...bearer(token), [ORGANIZATION_HEADER]: organizationId })
    : { ...bearer(token), [ORGANIZATION_HEADER]: organizationId };

const STEP_UP = "step-up-required";
const ENFORCED = {
  name: "Login protection",
  path: "/login",
  methods: ["POST"],
  mode: "enforce",
  limit: { requests: 10, window_s: 300, key: "ip", count: "failures" },
};
const MONITORED = { ...ENFORCED, mode: "monitor" };

describe("step-up on the rest of the sensitive acts (slice 24b2)", () => {
  let api: TestApi;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; email: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    return { token: SessionResponseSchema.parse(await verified.json()).session.token, email };
  }

  async function stepUp(who: { token: string; email: string }): Promise<void> {
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    const done = await api.app.request(
      "/v1/me/step-up/code",
      json({ code: sink.codeFor(who.email) }, bearer(who.token)),
    );
    expect(done.status).toBe(204);
  }

  async function setUp(email: string) {
    const owner = await signIn(email);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(owner.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const { app, shield_key } = await createAppFor(api, body.admin_key.key, { name: "Shop" });
    void shield_key;
    return { owner, org: body.organization.id, adminKey: body.admin_key.key, appId: app.id };
  }

  beforeAll(async () => {
    api = await makeTestApi({
      patches: FIXTURE_PATCH_CATALOG,
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("asks a member for a step-up before the safe-mode switch and the Guard switch, and not an admin key", async () => {
    const { owner, org, adminKey, appId } = await setUp("r-a@example.com");
    const safe = `/v1/apps/${appId}/environments/production/safe-mode`;
    const guard = `/v1/apps/${appId}/guard-switch`;
    expect(
      (await expectProblem(await api.app.request(safe, put({ on: true }, as(owner.token, org))), 403)).type,
    ).toContain(STEP_UP);
    expect(
      (await expectProblem(await api.app.request(guard, put({ level: "off" }, as(owner.token, org))), 403)).type,
    ).toContain(STEP_UP);
    expect((await api.app.request(safe, put({ on: true }, withReason(bearer(adminKey))))).status).toBe(200);
    expect((await api.app.request(guard, put({ level: "off" }, withReason(bearer(adminKey))))).status).toBe(200);
    await stepUp(owner);
    expect((await api.app.request(safe, put({ on: false }, as(owner.token, org)))).status).toBe(200);
    expect((await api.app.request(guard, put({ level: "on" }, as(owner.token, org)))).status).toBe(200);
  });

  it("asks for a step-up only when a Policy publish promotes a Rule to enforce", async () => {
    const { owner, org, appId } = await setUp("r-b@example.com");
    const path = `/v1/apps/${appId}/policies/production`;
    // Monitor edits need none.
    expect((await api.app.request(path, put({ rules: [MONITORED] }, as(owner.token, org)))).status).toBe(201);
    // A promotion does, and nothing is stored without it.
    const refused = await api.app.request(path, put({ rules: [ENFORCED], expected_version: 1 }, as(owner.token, org)));
    expect((await expectProblem(refused, 403)).type).toContain(STEP_UP);
    const unchanged = await api.app.request(path, { headers: as(owner.token, org, false) });
    expect(((await unchanged.json()) as { policy: { version: number } }).policy.version).toBe(1);
    await stepUp(owner);
    const published = await api.app.request(
      path,
      put({ rules: [ENFORCED], expected_version: 1 }, as(owner.token, org)),
    );
    expect(published.status).toBe(201);
  });

  it("asks for a step-up when a rollback would bring an enforced Rule back", async () => {
    const { owner, org, adminKey, appId } = await setUp("r-c@example.com");
    const path = `/v1/apps/${appId}/policies/production`;
    // Versions made with the admin key: 1 enforced, 2 monitored.
    expect((await api.app.request(path, put({ rules: [ENFORCED] }, withReason(bearer(adminKey))))).status).toBe(201);
    expect(
      (await api.app.request(path, put({ rules: [MONITORED], expected_version: 1 }, withReason(bearer(adminKey)))))
        .status,
    ).toBe(201);
    const rollback = await api.app.request(`${path}/rollback`, json({ version: 1 }, as(owner.token, org)));
    expect((await expectProblem(rollback, 403)).type).toContain(STEP_UP);
    await stepUp(owner);
    expect((await api.app.request(`${path}/rollback`, json({ version: 1 }, as(owner.token, org)))).status).toBe(201);
  });

  it("asks for a step-up before a Campaign starts, ahead of any other check", async () => {
    const { owner, org, adminKey } = await setUp("r-d@example.com");
    const start = (headers: Record<string, string>) => api.app.request("/v1/campaigns", json({}, headers));
    expect((await expectProblem(await start(as(owner.token, org)), 403)).type).toContain(STEP_UP);
    // An admin key and a stepped-up member reach the rest of the route (here a refusal for the empty body, not 403).
    expect((await start(withReason(bearer(adminKey)))).status).not.toBe(403);
    await stepUp(owner);
    expect((await start(as(owner.token, org))).status).not.toBe(403);
  });

  it("asks for a step-up before a virtual patch is enforced, and not before it is set back to monitor", async () => {
    const { owner, org, adminKey, appId } = await setUp("r-e@example.com");
    const path = `/v1/apps/${appId}/patches/vp_fixture_range_query/mode`;
    const enforce = { environment: "production", mode: "enforce", confirm: "vp_fixture_range_query" };
    expect((await expectProblem(await api.app.request(path, json(enforce, as(owner.token, org))), 403)).type).toContain(
      STEP_UP,
    );
    // Back to monitor is not a promotion; an admin key is not asked.
    const monitor = { environment: "production", mode: "monitor" };
    expect((await api.app.request(path, json(monitor, as(owner.token, org)))).status).toBe(200);
    expect((await api.app.request(path, json(enforce, withReason(bearer(adminKey))))).status).toBe(200);
    await api.app.request(path, json(monitor, withReason(bearer(adminKey))));
    await stepUp(owner);
    expect((await api.app.request(path, json(enforce, as(owner.token, org)))).status).toBe(200);
  });

  it("asks for a step-up before a containment block or lift and before an allowlist entry is added", async () => {
    const { owner, org, adminKey } = await setUp("r-f@example.com");
    const incident = `inc_${"0".repeat(24)}`;
    const containment = `cnt_${"0".repeat(24)}`;
    const calls: [string, Record<string, unknown>][] = [
      [`/v1/incidents/${incident}/containments`, {}],
      [`/v1/containments/${containment}/lift`, {}],
      ["/v1/allowlist", { cidr: "203.0.113.0/24", note: "office" }],
      // The review of 24b3: ignoring a Finding mutes it for up to 90 days.
      [`/v1/findings/fnd_${"0".repeat(24)}/ignore`, { reason: "accepted", until: "2027-01-10T00:00:00.000Z" }],
    ];
    for (const [path, body] of calls) {
      expect((await expectProblem(await api.app.request(path, json(body, as(owner.token, org))), 403)).type).toContain(
        STEP_UP,
      );
      // An admin key is not asked: it reaches the route (here a refusal for the unknown id, not 403).
      expect((await api.app.request(path, json(body, withReason(bearer(adminKey))))).status).not.toBe(403);
    }
    await stepUp(owner);
    for (const [path, body] of calls) {
      expect((await api.app.request(path, json(body, as(owner.token, org)))).status).not.toBe(403);
    }
  });

  it("asks for a step-up before an Incident's status is changed (slice 24b5)", async () => {
    const { owner, org, adminKey } = await setUp("r-h@example.com");
    const path = `/v1/incidents/inc_${"0".repeat(24)}`;
    const patch = (headers: Record<string, string>) =>
      api.app.request(path, { ...json({ status: "resolved" }, headers), method: "PATCH" });
    expect((await expectProblem(await patch(as(owner.token, org)), 403)).type).toContain(STEP_UP);
    // An admin key is not asked: it reaches the route (a refusal for the unknown id, not 403).
    expect((await patch(withReason(bearer(adminKey)))).status).toBe(404);
    await stepUp(owner);
    expect((await patch(as(owner.token, org))).status).toBe(404);
  });

  it("asks for a step-up before retention changes, a subject erasure and alert channels are made or removed", async () => {
    const { owner, org, adminKey } = await setUp("r-g@example.com");
    const calls: ["POST" | "PUT" | "DELETE", string, Record<string, unknown>][] = [
      ["PUT", "/v1/organization/retention", { event_retention_days: 7 }],
      ["POST", "/v1/subjects/erase", {}],
      ["POST", "/v1/alert-channels", {}],
      ["DELETE", `/v1/alert-channels/alc_${"0".repeat(24)}`, {}],
    ];
    const send = (method: string, path: string, body: Record<string, unknown>, headers: Record<string, string>) =>
      api.app.request(path, method === "DELETE" ? { method, headers } : { ...json(body, headers), method });
    for (const [method, path, body] of calls) {
      expect((await expectProblem(await send(method, path, body, as(owner.token, org)), 403)).type).toContain(STEP_UP);
      // An admin key is not asked: it reaches the route (a refusal of the empty body or the unknown id, not 403).
      expect((await send(method, path, body, withReason(bearer(adminKey)))).status).not.toBe(403);
    }
    // Lengthening the retention is not asked for a step-up.
    expect(
      (await send("PUT", "/v1/organization/retention", { event_retention_days: 90 }, as(owner.token, org))).status,
    ).toBe(200);
    await stepUp(owner);
    for (const [method, path, body] of calls) {
      expect((await send(method, path, body, as(owner.token, org))).status).not.toBe(403);
    }
  });
});
