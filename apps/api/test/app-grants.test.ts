import {
  AppGrantResponseSchema,
  AppSetupResponseSchema,
  ListAppsResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
  SwitchesResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { memberAppGate, stillAuthorized } from "../src/auth/authenticate.ts";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";

// Slice 26a: roles per App. A `member` has no access by itself; an Owner grants one App at a time, as viewer or admin.
// Owner, Admin and Viewer keep what they had.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-20T09:00:00.000Z");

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

const patch = (body: unknown, headers: Record<string, string>): RequestInit => ({
  ...json(body, headers),
  method: "PATCH",
});

const as = (token: string, organizationId: string): Record<string, string> => ({
  ...bearer(token),
  [ORGANIZATION_HEADER]: organizationId,
});

describe("roles per App (slice 26a)", () => {
  let api: TestApi;
  let n = 0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string; email: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id, email };
  }

  async function stepUp(who: { token: string; email: string }): Promise<void> {
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    const done = await api.app.request(
      "/v1/me/step-up/code",
      json({ code: sink.codeFor(who.email) }, bearer(who.token)),
    );
    expect(done.status).toBe(204);
  }

  /** An Organization with its Owner (stepped up) and two Apps, A and B. */
  async function world() {
    n += 1;
    const owner = await signIn(`g${n}-owner@example.com`);
    await stepUp(owner);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(owner.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const org = body.organization.id;
    const a = (await createAppFor(api, body.admin_key.key, { name: "Alpha" })).app.id;
    const b = (await createAppFor(api, body.admin_key.key, { name: "Beta" })).app.id;
    return { owner, org, a, b, adminKey: body.admin_key.key };
  }

  async function join(w: { org: string; owner: { token: string } }, label: string, role: string) {
    n += 1;
    const email = `g${n}-${label}@example.com`;
    await api.app.request("/v1/members/invitations", json({ email, role }, as(w.owner.token, w.org)));
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === w.org);
    await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(session.token)));
    return session;
  }

  /** A member with no Organization-wide access: invited as Viewer, then made `member` by the Owner. */
  async function scopedMember(w: Awaited<ReturnType<typeof world>>, label = "scoped") {
    const member = await join(w, label, "viewer");
    const res = await api.app.request(
      `/v1/members/${member.userId}`,
      patch({ role: "member" }, as(w.owner.token, w.org)),
    );
    expect(res.status).toBe(200);
    return member;
  }

  const grant = (w: { org: string; owner: { token: string } }, userId: string, appId: string, role: unknown) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, put({ role }, as(w.owner.token, w.org)));
  const revoke = (w: { org: string; owner: { token: string } }, userId: string, appId: string) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, { method: "DELETE", headers: as(w.owner.token, w.org) });
  const get = (token: string, org: string, path: string) => api.app.request(path, { headers: as(token, org) });
  const appsSeenBy = async (token: string, org: string): Promise<string[]> =>
    ListAppsResponseSchema.parse(await (await get(token, org, "/v1/apps")).json()).apps.map((app) => app.id);

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("gives a member with no grant nothing: an empty list of Apps and 403 on every App", async () => {
    const w = await world();
    const member = await scopedMember(w);
    expect(await appsSeenBy(member.token, w.org)).toEqual([]);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.a}`), 403);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.a}/policies/development`), 403);
  });

  it("a viewer grant reads that App only; the other App and every Organization-wide route stay closed", async () => {
    const w = await world();
    const member = await scopedMember(w);
    const res = await grant(w, member.userId, w.a, "viewer");
    expect(res.status).toBe(200);
    expect(AppGrantResponseSchema.parse(await res.json()).grant).toMatchObject({ app_id: w.a, role: "viewer" });

    expect(await appsSeenBy(member.token, w.org)).toEqual([w.a]);
    expect((await get(member.token, w.org, `/v1/apps/${w.a}`)).status).toBe(200);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.b}`), 403);
    // The set-up too, with the Shield versions of the App (slice 56).
    const setup = await get(member.token, w.org, `/v1/apps/${w.a}/setup`);
    expect(AppSetupResponseSchema.parse(await setup.json()).shield_versions).toEqual([]);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.b}/setup`), 403);
    for (const path of ["/v1/keys", "/v1/rules-of-engagement", "/v1/audit", "/v1/members", "/v1/organization/export"]) {
      await expectProblem(await get(member.token, w.org, path), 403);
    }
    // A viewer grant changes nothing.
    await expectProblem(
      await api.app.request(`/v1/apps/${w.a}/policies/development`, put({ rules: [] }, as(member.token, w.org))),
      403,
    );
  });

  // Slice 26i: the Console opens every page with this read; refused, no page opened for a Member.
  it("reads the name of the Organization it belongs to, with or without a grant, and nothing below it", async () => {
    const w = await world();
    const member = await scopedMember(w);
    const answer = await get(member.token, w.org, "/v1/organization");
    expect(answer.status).toBe(200);
    expect(await answer.json()).toEqual(await (await get(w.owner.token, w.org, "/v1/organization")).json());
    for (const path of ["/v1/organization/export", "/v1/organization/deletion", "/v1/organization/retention"])
      await expectProblem(await get(member.token, w.org, path), 403);
    const other = await world();
    await expectProblem(await get(member.token, other.org, "/v1/organization"), 403);
    // Removed from the Organization: the next read is refused, which the Console takes for "choose again".
    const removed = await api.app.request(`/v1/members/${member.userId}`, {
      method: "DELETE",
      headers: as(w.owner.token, w.org),
    });
    expect(removed.status).toBe(204);
    await expectProblem(await get(member.token, w.org, "/v1/organization"), 403);
  });

  // Slice 26i: an App in safe mode blocks nothing, and its Member was not told.
  it("shows a Member the switches of their Apps, never another App's", async () => {
    const w = await world();
    const member = await scopedMember(w);
    const switches = async (token: string) => {
      const res = await get(token, w.org, "/v1/switches");
      expect(res.status).toBe(200);
      return SwitchesResponseSchema.parse(await res.json());
    };
    for (const appId of [w.a, w.b]) {
      const headers = { ...as(w.owner.token, w.org), ...withReason() };
      const safe = `/v1/apps/${appId}/environments/production/safe-mode`;
      expect((await api.app.request(safe, put({ on: true }, headers))).status).toBe(200);
      const guard = await api.app.request(`/v1/apps/${appId}/guard-switch`, put({ level: "off" }, headers));
      expect(guard.status, await guard.clone().text()).toBe(200);
    }
    await expectProblem(await get(member.token, w.org, "/v1/switches"), 403);
    await grant(w, member.userId, w.a, "viewer");
    const theirs = await switches(member.token);
    expect(theirs.safe_mode.app_environments.map((row) => row.app_id)).toEqual([w.a]);
    expect(theirs.guard.apps.map((row) => row.app_id)).toEqual([w.a]);
    const all = await switches(w.owner.token);
    expect(all.safe_mode.app_environments.map((row) => row.app_id).sort()).toEqual([w.a, w.b].sort());
    expect(all.guard.apps.map((row) => row.app_id).sort()).toEqual([w.a, w.b].sort());
    expect(theirs.safe_mode.global).toEqual(all.safe_mode.global);
  });

  it("an admin grant writes on that App, still not on another, and never deletes the App", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await grant(w, member.userId, w.a, "admin");
    const write = await api.app.request(
      `/v1/apps/${w.a}/policies/development`,
      put({ rules: [] }, as(member.token, w.org)),
    );
    expect(write.status).not.toBe(403);
    expect(write.status).not.toBe(401);
    const other = await api.app.request(
      `/v1/apps/${w.b}/policies/development`,
      put({ rules: [] }, as(member.token, w.org)),
    );
    await expectProblem(other, 403);
    // No route deletes an App today; the gate refuses it for a Member for when one does.
    const me = {
      kind: "admin",
      organizationId: w.org,
      actor: { kind: "user", userId: member.userId },
      actorId: member.userId,
    } as const;
    expect(await memberAppGate(api.db, me, w.a, "DELETE", `/v1/apps/${w.a}`)).toBe("refused");
    expect(await memberAppGate(api.db, me, w.a, "PUT", `/v1/apps/${w.a}/policies/development`)).toBe("admin");
    expect(await appsSeenBy(w.owner.token, w.org)).toEqual(expect.arrayContaining([w.a, w.b]));
  });

  it("leaves Owner, Admin and Viewer as they were, on every App", async () => {
    const w = await world();
    const admin = await join(w, "admin", "admin");
    const viewer = await join(w, "viewer", "viewer");
    for (const who of [w.owner, admin, viewer]) {
      expect(await appsSeenBy(who.token, w.org)).toEqual(expect.arrayContaining([w.a, w.b]));
      expect((await get(who.token, w.org, `/v1/apps/${w.b}`)).status).toBe(200);
    }
    await expectProblem(
      await api.app.request(`/v1/apps/${w.a}/policies/development`, put({ rules: [] }, as(viewer.token, w.org))),
      403,
    );
  });

  it("is managed by an Owner after a step-up, on a member that has no Organization-wide role, and audited", async () => {
    const w = await world();
    const member = await scopedMember(w);
    const admin = await join(w, "admin", "admin");
    await stepUp(admin);
    await expectProblem(await grant({ ...w, owner: admin }, member.userId, w.a, "viewer"), 403);
    // A step-up is asked again once ten minutes are gone: another Owner session without one.
    const second = await signIn(w.owner.email);
    expect(
      (await expectProblem(await grant({ ...w, owner: second }, member.userId, w.a, "viewer"), 403)).type,
    ).toContain("step-up");
    await expectProblem(await grant(w, member.userId, w.a, "owner"), 400);
    await expectProblem(await grant(w, member.userId, "app_000000000000000000000000", "viewer"), 404);
    await expectProblem(await grant(w, "usr_000000000000000000000000", w.a, "viewer"), 404);
    // A member with an Organization-wide role needs no grant.
    await expectProblem(await grant(w, admin.userId, w.a, "viewer"), 409);
    await grant(w, member.userId, w.a, "viewer");
    const audit = await (await get(w.owner.token, w.org, "/v1/audit")).text();
    expect(audit).toContain("member.app_access.set");
    const listed = await (await get(w.owner.token, w.org, `/v1/members/${member.userId}/apps`)).json();
    expect(grantsOf(listed)).toEqual([{ app_id: w.a, role: "viewer" }]);
  });

  it("ends at the next request when the grant is revoked, the role changes or the member is removed", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await grant(w, member.userId, w.a, "admin");
    expect((await get(member.token, w.org, `/v1/apps/${w.a}`)).status).toBe(200);
    expect(await stillAuthorized(api.db, member.token, w.org, new Date(T0), w.a)).toBe(true);

    expect((await revoke(w, member.userId, w.a)).status).toBe(204);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.a}`), 403);
    // A live stream asks the same question.
    expect(await stillAuthorized(api.db, member.token, w.org, new Date(T0), w.a)).toBe(false);

    // A role change away from `member` drops the grants; becoming `member` again starts from nothing.
    await grant(w, member.userId, w.b, "viewer");
    await api.app.request(`/v1/members/${member.userId}`, patch({ role: "viewer" }, as(w.owner.token, w.org)));
    await api.app.request(`/v1/members/${member.userId}`, patch({ role: "member" }, as(w.owner.token, w.org)));
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.b}`), 403);
    expect(await appsSeenBy(member.token, w.org)).toEqual([]);

    await grant(w, member.userId, w.b, "viewer");
    expect(
      (await api.app.request(`/v1/members/${member.userId}`, { method: "DELETE", headers: as(w.owner.token, w.org) }))
        .status,
    ).toBe(204);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${w.b}`), 403);
  });

  it("does not let a grant reach another Organization's App", async () => {
    const w = await world();
    const other = await world();
    const member = await scopedMember(w);
    await expectProblem(await grant(w, member.userId, other.a, "viewer"), 404);
    await expectProblem(await get(member.token, w.org, `/v1/apps/${other.a}`), 403);
  });
});

/** The grants of `GET /v1/members/:userId/apps`, as (app, role) pairs. */
function grantsOf(value: unknown): { app_id: string; role: string }[] {
  return (value as { grants: { app_id: string; role: string }[] }).grants.map(({ app_id, role }) => ({ app_id, role }));
}
