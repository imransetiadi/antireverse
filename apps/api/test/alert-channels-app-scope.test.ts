import { MeResponseSchema, ORGANIZATION_HEADER, SessionResponseSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { listActiveChannelIds } from "../src/stores/alert-channels.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi } from "./helpers.ts";

// Slice 26f2: an alert channel can be tagged to one App. A Member with an admin grant manages the channels of their
// App only; a tagged channel hears of that App's Incidents alone, an untagged one of every App's.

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

describe("alert channels scoped to an App (slice 26f2)", () => {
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
  const get = (token: string, org: string, path: string) => api.app.request(path, { headers: as(token, org) });

  const send = (token: string, org: string, method: string, path: string, body?: unknown) =>
    api.app.request(path, { ...json(body ?? {}, as(token, org)), method });
  const hook = (name: string, appId?: string) => ({
    kind: "webhook",
    name,
    url: `https://hooks.example.com/ar/${name}`,
    ...(appId === undefined ? {} : { app_id: appId }),
  });

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      resolve: async () => [{ address: "93.184.216.34", family: 4 }],
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  const listed = async (token: string, org: string) =>
    (
      (await (await get(token, org, "/v1/alert-channels")).json()) as {
        channels: { id: string; name: string; app_id: string | null }[];
      }
    ).channels;
  const idOf = async (res: Response) => ((await res.json()) as { channel: { id: string } }).channel.id;

  it("lets a Member add, list and remove channels of the App they administer, and nothing else", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);
    await stepUp(w.owner);
    const orgWide = await send(w.owner.token, w.org, "POST", "/v1/alert-channels", hook("orgwide"));
    expect(orgWide.status).toBe(201);
    const orgWideId = await idOf(orgWide);
    const forB = await send(w.owner.token, w.org, "POST", "/v1/alert-channels", hook("forb", w.b));
    expect(forB.status).toBe(201);
    const forBId = await idOf(forB);

    const mine = await send(member.token, w.org, "POST", "/v1/alert-channels", hook("mine", w.a));
    expect(mine.status).toBe(201);
    const mineBody = (await mine.json()) as { channel: { id: string; app_id: string } };
    expect(mineBody.channel.app_id).toBe(w.a);
    await expectProblem(await send(member.token, w.org, "POST", "/v1/alert-channels", hook("noapp")), 403);
    await expectProblem(await send(member.token, w.org, "POST", "/v1/alert-channels", hook("onb", w.b)), 403);
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/alert-channels", hook("ghost", "app_000000000000000000000000")),
      404,
    );

    const seen = await listed(member.token, w.org);
    expect(seen.map((channel) => channel.id).sort()).toEqual([forBId, mineBody.channel.id].sort());
    expect((await listed(w.owner.token, w.org)).length).toBe(3);

    await expectProblem(await send(member.token, w.org, "POST", `/v1/alert-channels/${orgWideId}/test`), 404);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/alert-channels/${forBId}/test`), 403);
    await expectProblem(await send(member.token, w.org, "DELETE", `/v1/alert-channels/${orgWideId}`), 404);
    await expectProblem(await send(member.token, w.org, "DELETE", `/v1/alert-channels/${forBId}`), 403);
    expect((await send(member.token, w.org, "DELETE", `/v1/alert-channels/${mineBody.channel.id}`)).status).toBe(204);
  });

  it("alerts a tagged channel about its own App only, and an untagged one about every App", async () => {
    const w = await world();
    await stepUp(w.owner);
    const ids: Record<string, string> = {};
    for (const [name, appId] of [
      ["all", undefined],
      ["a", w.a],
      ["b", w.b],
    ] as const) {
      const res = await send(w.owner.token, w.org, "POST", "/v1/alert-channels", hook(name, appId));
      expect(res.status).toBe(201);
      ids[name] = await idOf(res);
    }
    const forApp = (appId: string) => api.db.tx({ organizationId: w.org }, (q) => listActiveChannelIds(q, appId));
    expect((await forApp(w.a)).sort()).toEqual([ids.all, ids.a].sort());
    expect((await forApp(w.b)).sort()).toEqual([ids.all, ids.b].sort());
  });
});
