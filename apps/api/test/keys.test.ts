import {
  ApiKeysResponseSchema,
  AUTH_LIMITS,
  CreateApiKeyResponseSchema,
  ListAuditResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { stillAuthorized } from "../src/auth/authenticate.ts";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 24c2: the API keys page. Any admin principal lists the keys (never a secret); only an Owner, signed in, makes an
// admin key (shown once, optionally expiring) or revokes one. An expired key is refused as a revoked one is.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-18T09:00:00.000Z");
const DAY = 86_400_000;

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

const as = (token: string, organizationId: string): Record<string, string> => ({
  ...bearer(token),
  [ORGANIZATION_HEADER]: organizationId,
});

describe("API keys page (slice 24c2)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string }> {
    expect((await api.app.request("/v1/auth/email/start", json({ email }))).status).toBe(202);
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    await stepUp(body.session.token, email);
    return { token: body.session.token, userId: body.user.id };
  }

  /** Slice 24b: the sensitive acts of a member need a step-up; the tests confirm with a fresh email code. */
  async function stepUp(token: string, email: string): Promise<void> {
    expect((await api.app.request("/v1/me/step-up/code/start", json({}, bearer(token)))).status).toBe(202);
    const done = await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(token)));
    expect(done.status).toBe(204);
  }

  async function organizationOf(token: string): Promise<{ id: string; adminKey: string }> {
    const res = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(token)));
    const body = (await res.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    return { id: body.organization.id, adminKey: body.admin_key.key };
  }

  async function addMember(owner: { token: string }, org: string, email: string, role: string) {
    await api.app.request("/v1/members/invitations", json({ email, role }, as(owner.token, org)));
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === org);
    if (invitation === undefined) throw new Error("No invitation.");
    await api.app.request(`/v1/me/invitations/${invitation.id}/accept`, json({}, bearer(session.token)));
    return session;
  }

  const create = (headers: Record<string, string>, body: unknown) => api.app.request("/v1/keys", json(body, headers));
  const list = async (headers: Record<string, string>) =>
    ApiKeysResponseSchema.parse(await (await api.app.request("/v1/keys", { headers })).json()).keys;

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(clock),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });

  afterAll(async () => {
    await api.close();
  });

  it("lists the Organization's keys, admin and Shield, without any secret", async () => {
    const owner = await signIn("k-owner1@example.com");
    const org = await organizationOf(owner.token);
    const app = await createAppFor(api, org.adminKey);
    const keys = await list(as(owner.token, org.id));
    expect(keys.map((key) => key.kind).sort()).toEqual(["admin", "shield"]);
    const shield = keys.find((key) => key.kind === "shield");
    expect(shield).toMatchObject({ app_id: app.app.id, environment: app.shield_key.environment });
    const text = JSON.stringify(keys);
    expect(text).not.toContain(org.adminKey.slice(-43));
    expect(text).not.toContain(app.shield_key.key.slice(-43));
    // An admin key lists too.
    expect(await list(bearer(org.adminKey))).toHaveLength(2);
  });

  it("lets only a signed-in Owner make a key, and shows it once", async () => {
    const owner = await signIn("k-owner2@example.com");
    const org = await organizationOf(owner.token);
    const admin = await addMember(owner, org.id, "k-admin2@example.com", "admin");
    const viewer = await addMember(owner, org.id, "k-viewer2@example.com", "viewer");
    for (const headers of [bearer(org.adminKey), as(admin.token, org.id), as(viewer.token, org.id)]) {
      expect((await create(headers, { name: "CI" })).status).toBe(403);
    }
    const made = await create(as(owner.token, org.id), { name: "  CI deploy  ", expires_in_days: 30 });
    expect(made.status).toBe(201);
    const { admin_key } = CreateApiKeyResponseSchema.parse(await made.json());
    api.issuedKeys.push(admin_key.key);
    expect(admin_key).toMatchObject({ name: "CI deploy", kind: "admin", created_by: owner.userId });
    expect(Date.parse(admin_key.expires_at as string)).toBe(clock + 30 * DAY);
    // The new key works, and the list never shows it again.
    expect((await api.app.request("/v1/organization", { headers: bearer(admin_key.key) })).status).toBe(200);
    const listed = await list(as(owner.token, org.id));
    expect(JSON.stringify(listed)).not.toContain(admin_key.key.slice(-43));
    expect(listed.find((key) => key.id === admin_key.id)).toMatchObject({ name: "CI deploy" });
  });

  it("validates the name and the expiry", async () => {
    const owner = await signIn("k-owner3@example.com");
    const org = await organizationOf(owner.token);
    const headers = as(owner.token, org.id);
    for (const body of [
      {},
      { name: "" },
      { name: "x".repeat(65) },
      { name: "ok", expires_in_days: 0 },
      { name: "ok", expires_in_days: 366 },
      { name: "ok", expires_in_days: 1.5 },
      { name: "ok", extra: 1 },
      { name: "a\u0000b" },
    ]) {
      expect((await create(headers, body)).status).toBe(400);
    }
  });

  it("caps the active admin keys of an Organization", async () => {
    const owner = await signIn("k-owner4@example.com");
    const org = await organizationOf(owner.token);
    const headers = as(owner.token, org.id);
    for (let i = 1; i < AUTH_LIMITS.adminKeysPerOrganization; i++) {
      expect((await create(headers, { name: `key ${i}` })).status).toBe(201);
    }
    const refused = await expectProblem(await create(headers, { name: "one too many" }), 409);
    expect(refused.reason).toBe("key-limit");
  });

  it("revokes an admin key (Owner only) and refuses unknown, repeated and Shield keys", async () => {
    const owner = await signIn("k-owner5@example.com");
    const org = await organizationOf(owner.token);
    const admin = await addMember(owner, org.id, "k-admin5@example.com", "admin");
    const app = await createAppFor(api, org.adminKey);
    const { admin_key } = CreateApiKeyResponseSchema.parse(
      await (await create(as(owner.token, org.id), { name: "temp" })).json(),
    );
    api.issuedKeys.push(admin_key.key);
    const del = (headers: Record<string, string>, id: string) =>
      api.app.request(`/v1/keys/${id}`, { method: "DELETE", headers });
    expect((await del(as(admin.token, org.id), admin_key.id)).status).toBe(403);
    expect((await del(as(owner.token, org.id), admin_key.id)).status).toBe(204);
    expect((await api.app.request("/v1/organization", { headers: bearer(admin_key.key) })).status).toBe(401);
    expect((await del(as(owner.token, org.id), admin_key.id)).status).toBe(404);
    expect((await del(as(owner.token, org.id), "key_000000000000000000000000")).status).toBe(404);
    expect((await del(as(owner.token, org.id), "nope")).status).toBe(404);
    const shieldId = (await list(as(owner.token, org.id))).find((key) => key.kind === "shield")?.id as string;
    expect((await del(as(owner.token, org.id), shieldId)).status).toBe(404);
    expect((await api.app.request("/v1/organization", { headers: bearer(org.adminKey) })).status).toBe(200);
    const revoked = (await list(as(owner.token, org.id))).find((key) => key.id === admin_key.id);
    expect(revoked?.revoked_at).not.toBeNull();
    expect(app.shield_key.key).toBeDefined();
  });

  it("refuses an expired key as a revoked one, by the API's clock, and stops a live stream's re-check", async () => {
    const owner = await signIn("k-owner6@example.com");
    const org = await organizationOf(owner.token);
    const { admin_key } = CreateApiKeyResponseSchema.parse(
      await (await create(as(owner.token, org.id), { name: "short", expires_in_days: 1 })).json(),
    );
    api.issuedKeys.push(admin_key.key);
    const probe = () => api.app.request("/v1/organization", { headers: bearer(admin_key.key) });
    expect((await probe()).status).toBe(200);
    expect(await stillAuthorized(api.db, admin_key.key, org.id, new Date(clock))).toBe(true);
    clock += DAY + 1_000;
    expect((await probe()).status).toBe(401);
    expect(await stillAuthorized(api.db, admin_key.key, org.id, new Date(clock))).toBe(false);
    clock = T0;
  });

  it("audits creation and revocation by the user, naming the key but never the secret", async () => {
    const owner = await signIn("k-owner7@example.com");
    const org = await organizationOf(owner.token);
    const { admin_key } = CreateApiKeyResponseSchema.parse(
      await (await create(as(owner.token, org.id), { name: "audited", expires_in_days: 7 })).json(),
    );
    api.issuedKeys.push(admin_key.key);
    await api.app.request(`/v1/keys/${admin_key.id}`, { method: "DELETE", headers: as(owner.token, org.id) });
    const audit = ListAuditResponseSchema.parse(
      await (await api.app.request("/v1/audit?limit=100", { headers: as(owner.token, org.id) })).json(),
    );
    const entries = audit.entries.filter((entry) => entry.action.startsWith("key."));
    expect(entries.map((entry) => entry.action).sort()).toEqual(["key.create", "key.revoke"]);
    for (const entry of entries) {
      expect(entry.actor).toMatchObject({ kind: "user", user_id: owner.userId });
      expect(entry.target).toMatchObject({ kind: "api_key", id: admin_key.id });
      expect(entry.summary).toContain(admin_key.id);
      expect(entry.summary).not.toContain(admin_key.key.slice(-43));
    }
    expect(entries.find((entry) => entry.action === "key.create")?.summary).toContain("audited");
  });
});
