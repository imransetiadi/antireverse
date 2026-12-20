import {
  InvitationsResponseSchema,
  ListAppsResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi } from "./helpers.ts";

// Slice 26d: an invitation as `member` carries per-App grants that the person gets on accepting it.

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

const as = (token: string, organizationId: string): Record<string, string> => ({
  ...bearer(token),
  [ORGANIZATION_HEADER]: organizationId,
});

describe("invitations that carry grants (slice 26d)", () => {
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

  const get = (token: string, org: string, path: string) => api.app.request(path, { headers: as(token, org) });

  const invite = (w: { org: string; owner: { token: string } }, email: string, role: string, grants?: unknown) =>
    api.app.request(
      "/v1/members/invitations",
      json({ email, role, ...(grants === undefined ? {} : { grants }) }, as(w.owner.token, w.org)),
    );

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("gives the invited Member the listed Apps on accepting, and nothing else", async () => {
    const w = await world();
    n += 1;
    const email = `g${n}-guest@example.com`;
    const made = await invite(w, email, "member", [{ app_id: w.a, role: "viewer" }]);
    expect(made.status).toBe(201);
    const listed = InvitationsResponseSchema.parse(
      await (await get(w.owner.token, w.org, "/v1/members/invitations")).json(),
    );
    expect(listed.invitations[0]?.role).toBe("member");
    expect(listed.invitations[0]?.grants).toEqual([{ app_id: w.a, role: "viewer" }]);

    const guest = await signIn(email);
    const me = MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(guest.token) })).json());
    const invitation = me.invitations.find((item) => item.organization.id === w.org);
    expect(invitation?.role).toBe("member");
    const accepted = await api.app.request(
      `/v1/me/invitations/${invitation?.id}/accept`,
      json({}, bearer(guest.token)),
    );
    expect(accepted.status).toBe(200);

    const apps = ListAppsResponseSchema.parse(await (await get(guest.token, w.org, "/v1/apps")).json());
    expect(apps.apps.map((app) => app.id)).toEqual([w.a]);
    await expectProblem(await get(guest.token, w.org, `/v1/apps/${w.b}`), 403);
    expect((await get(guest.token, w.org, `/v1/apps/${w.a}`)).status).toBe(200);
    // A viewer grant reads only.
    const write = await api.app.request(`/v1/apps/${w.a}/policies/production`, {
      ...put({}, as(guest.token, w.org)),
    });
    expect(write.status).toBe(403);
  });

  it("invites a Member with no grants (sees nothing yet), and a non-Member never with grants", async () => {
    const w = await world();
    n += 1;
    expect((await invite(w, `g${n}-none@example.com`, "member")).status).toBe(201);
    n += 1;
    await expectProblem(await invite(w, `g${n}-bad@example.com`, "viewer", [{ app_id: w.a, role: "viewer" }]), 400);
  });

  it("refuses unknown or foreign Apps, a repeated App and a bad grant role", async () => {
    const w = await world();
    const other = await world();
    n += 1;
    const email = `g${n}-x@example.com`;
    await expectProblem(await invite(w, email, "member", [{ app_id: other.a, role: "viewer" }]), 404);
    await expectProblem(
      await invite(w, email, "member", [{ app_id: "app_000000000000000000000000", role: "viewer" }]),
      404,
    );
    await expectProblem(
      await invite(w, email, "member", [
        { app_id: w.a, role: "viewer" },
        { app_id: w.a, role: "admin" },
      ]),
      400,
    );
    await expectProblem(await invite(w, email, "member", [{ app_id: w.a, role: "owner" }]), 400);
    // Nothing was left behind by the refused attempts.
    const listed = InvitationsResponseSchema.parse(
      await (await get(w.owner.token, w.org, "/v1/members/invitations")).json(),
    );
    expect(listed.invitations).toEqual([]);
  });
});
