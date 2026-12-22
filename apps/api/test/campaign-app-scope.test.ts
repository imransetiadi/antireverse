import {
  CurrentRulesOfEngagementResponseSchema,
  campaignAuthorisationPhrase,
  confirmationPhrase,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { Fetcher, Resolver } from "../src/prove/verify.ts";
import { endCampaign } from "../src/stores/campaigns.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";

// Slice 26f3: targets and Campaigns can be tagged to one App. A Member with an admin grant adds, verifies and removes
// the targets of their App, and creates, reads and stops its Campaigns; the Rules of Engagement stay with the
// Organization's Owner and Admin.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-11-16T10:00:00.000Z"); // a Monday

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

describe("targets and Campaigns scoped to an App (slice 26f3)", () => {
  let api: TestApi;
  let n = 0;
  const sink = recordingSink();
  const txt = new Map<string, string[][]>();
  const resolver: Resolver = {
    async txt(name) {
      const records = txt.get(name);
      if (records === undefined) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
      return records;
    },
    async addresses() {
      throw new Error("not used");
    },
  };
  const fetcher: Fetcher = async () => ({ ok: false, reason: "status" });
  const service: CampaignService & { enabled: boolean } = {
    enabled: true,
    wake: () => {},
    abort: async () => {},
    isActive: () => false,
    cut: async () => {},
    operatorStop: async () => 0,
    activeCount: async () => 0,
  };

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
    const owner = await signIn(`h${n}-owner@example.com`);
    await stepUp(owner);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(owner.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const org = body.organization.id;
    const a = (await createAppFor(api, body.admin_key.key, { name: "Alpha" })).app.id;
    const b = (await createAppFor(api, body.admin_key.key, { name: "Beta" })).app.id;
    return { owner, org, a, b, adminKey: body.admin_key.key };
  }
  type World = Awaited<ReturnType<typeof world>>;

  async function scopedMember(w: World, label = "scoped") {
    n += 1;
    const email = `h${n}-${label}@example.com`;
    await api.app.request("/v1/members/invitations", json({ email, role: "viewer" }, as(w.owner.token, w.org)));
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === w.org);
    await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(session.token)));
    const res = await api.app.request(
      `/v1/members/${session.userId}`,
      patch({ role: "member" }, as(w.owner.token, w.org)),
    );
    expect(res.status).toBe(200);
    return session;
  }
  const grant = (w: World, userId: string, appId: string, role: unknown) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, put({ role }, as(w.owner.token, w.org)));
  const send = (token: string, org: string, method: string, path: string, body?: unknown, reason = true) =>
    api.app.request(path, {
      ...json(body ?? {}, { ...as(token, org), ...(reason ? withReason() : {}) }),
      method,
    });
  const get = (token: string, org: string, path: string) => api.app.request(path, { headers: as(token, org) });

  /** A target of the Organization, added by the admin key, verified, optionally tagged to an App. */
  async function ownerTarget(w: World, host: string, appId?: string): Promise<string> {
    const added = TargetResponseSchema.parse(
      await (
        await api.app.request(
          "/v1/targets",
          json({ host, ...(appId === undefined ? {} : { app_id: appId }) }, bearer(w.adminKey)),
        )
      ).json(),
    );
    txt.set(added.verification.dns_name, [[added.verification.dns_value]]);
    const verified = await api.app.request(`/v1/targets/${added.target.id}/verify`, {
      method: "POST",
      headers: bearer(w.adminKey),
    });
    expect(verified.status).toBe(200);
    return added.target.id;
  }
  async function sign(w: World, scope: string[]): Promise<void> {
    const res = await api.app.request(
      "/v1/rules-of-engagement",
      json(
        {
          scope,
          exclusions: [],
          intensity: "safe-active",
          window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" },
          contacts: ["security@acme.test"],
          confirm: confirmationPhrase("safe-active"),
        },
        { ...bearer(w.adminKey), ...withReason() },
      ),
    );
    expect(res.status, await res.clone().text()).toBe(201);
  }
  const campaignBody = (targetId: string, host: string) => ({
    target_id: targetId,
    intensity: "passive",
    confirm: campaignAuthorisationPhrase(host),
    staging: true,
  });
  const finish = (w: World, id: string) =>
    api.db.tx({ organizationId: w.org }, (q) =>
      endCampaign(q, id, { reason: "owner_stop", started: false, checks: null, at: new Date(T0) }),
    );
  const idOf = async (res: Response, key: "target" | "campaign") =>
    ((await res.json()) as Record<string, { id: string }>)[key]?.id ?? "";

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      prove: { resolver, fetcher },
      campaigns: service,
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("lets a Member add, verify, read and remove the targets of the App they administer, and nothing else", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);
    const orgWide = await ownerTarget(w, "org-wide.acme-shop.io");
    const forB = await ownerTarget(w, "beta.acme-shop.io", w.b);

    const mine = await send(member.token, w.org, "POST", "/v1/targets", { host: "alpha.acme-shop.io", app_id: w.a });
    expect(mine.status).toBe(201);
    const created = TargetResponseSchema.parse(await mine.clone().json());
    expect(created.target.app_id).toBe(w.a);
    const mineId = created.target.id;
    await expectProblem(await send(member.token, w.org, "POST", "/v1/targets", { host: "noapp.acme-shop.io" }), 403);
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/targets", { host: "onb.acme-shop.io", app_id: w.b }),
      403,
    );
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/targets", {
        host: "ghost.acme-shop.io",
        app_id: "app_000000000000000000000000",
      }),
      404,
    );

    const listed = (await (await get(member.token, w.org, "/v1/targets")).json()) as { targets: { id: string }[] };
    expect(listed.targets.map((target) => target.id).sort()).toEqual([forB, mineId].sort());
    const all = (await (await get(w.owner.token, w.org, "/v1/targets")).json()) as { targets: unknown[] };
    expect(all.targets.length).toBe(3);

    expect((await get(member.token, w.org, `/v1/targets/${mineId}`)).status).toBe(200);
    await expectProblem(await get(member.token, w.org, `/v1/targets/${orgWide}`), 404);
    await expectProblem(await get(member.token, w.org, `/v1/targets/${forB}`), 403);

    txt.set(created.verification.dns_name, [[created.verification.dns_value]]);
    expect((await send(member.token, w.org, "POST", `/v1/targets/${mineId}/verify`)).status).toBe(200);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/targets/${orgWide}/verify`), 404);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/targets/${forB}/verify`), 403);

    await expectProblem(await send(member.token, w.org, "DELETE", `/v1/targets/${orgWide}`), 404);
    await expectProblem(await send(member.token, w.org, "DELETE", `/v1/targets/${forB}`), 403);
    expect((await send(member.token, w.org, "DELETE", `/v1/targets/${mineId}`)).status).toBe(204);
  });

  it("keeps the Rules of Engagement closed to a Member, and every write closed to a viewer grant", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200);
    await expectProblem(await get(member.token, w.org, "/v1/rules-of-engagement"), 403);
    await expectProblem(await send(member.token, w.org, "POST", "/v1/rules-of-engagement", {}), 403);
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/targets", { host: "v.acme-shop.io", app_id: w.a }),
      403,
    );
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/campaigns", campaignBody("tgt_000000000000000000000000", "x.io")),
      403,
    );
  });

  // Slice 26i: the person who launches a test sees the limits it runs under, and nothing of other Apps or people.
  it("shows a Member the current Rules without other Apps' targets and without the contacts", async () => {
    const w = await world();
    const member = await scopedMember(w);
    const orgTarget = await ownerTarget(w, "org-wide.acme-shop.io");
    const aTarget = await ownerTarget(w, "alpha.acme-shop.io", w.a);
    const bTarget = await ownerTarget(w, "beta.acme-shop.io", w.b);
    const path = "/v1/rules-of-engagement/current";
    const read = async (token: string) => {
      const res = await get(token, w.org, path);
      expect(res.status, await res.clone().text()).toBe(200);
      const text = await res.text();
      return { text, version: CurrentRulesOfEngagementResponseSchema.parse(JSON.parse(text)).version };
    };
    // No grant: closed. With one: null before the first version, as for everyone.
    await expectProblem(await get(member.token, w.org, path), 403);
    expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200);
    expect((await read(member.token)).version).toBeNull();

    await sign(w, [orgTarget, aTarget, bTarget]);
    const whole = await read(w.owner.token);
    expect(whole.version).toMatchObject({ scope: [orgTarget, aTarget, bTarget], contacts: ["security@acme.test"] });
    expect(whole.version).not.toHaveProperty("partial");
    const theirs = await read(member.token);
    expect(theirs.version).toEqual({ ...whole.version, scope: [aTarget], contacts: [], partial: true });
    for (const hidden of [orgTarget, bTarget, "security@acme.test"]) expect(theirs.text).not.toContain(hidden);

    // Signed without any target of theirs: the limits, and an empty scope.
    await sign(w, [orgTarget]);
    expect((await read(member.token)).version).toMatchObject({ scope: [], contacts: [], partial: true });
    // Every other method and the list of versions stay closed, and so does a Member of another Organization.
    for (const method of ["POST", "PUT", "DELETE"])
      expect((await send(member.token, w.org, method, path)).status, method).not.toBe(200);
    await expectProblem(await get(member.token, w.org, "/v1/rules-of-engagement"), 403);
    const other = await world();
    await expectProblem(await get(member.token, other.org, path), 403);
  });

  it("lets a Member create, read and stop the Campaigns of their App only", async () => {
    const w = await world();
    const member = await scopedMember(w);
    await stepUp(member);
    expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);
    const hosts = { org: "org-wide.acme-shop.io", a: "alpha.acme-shop.io", b: "beta.acme-shop.io" };
    const orgTarget = await ownerTarget(w, hosts.org);
    const aTarget = await ownerTarget(w, hosts.a, w.a);
    const bTarget = await ownerTarget(w, hosts.b, w.b);
    await sign(w, [orgTarget, aTarget, bTarget]);

    // The owner's Campaigns on the Organization's target and on B's, one after the other (one runs at a time).
    const orgCampaign = await idOf(
      await send(w.adminKey, w.org, "POST", "/v1/campaigns", campaignBody(orgTarget, hosts.org)),
      "campaign",
    );
    expect(orgCampaign).not.toBe("");
    await finish(w, orgCampaign);
    const bRes = await send(w.adminKey, w.org, "POST", "/v1/campaigns", campaignBody(bTarget, hosts.b));
    expect(bRes.status).toBe(202);
    const bBody = (await bRes.json()) as { campaign: { id: string; app_id: string | null } };
    expect(bBody.campaign.app_id).toBe(w.b);
    await finish(w, bBody.campaign.id);

    // The Member: A's target works; the Organization's target does not exist for them; B's is read-only.
    const mine = await send(member.token, w.org, "POST", "/v1/campaigns", campaignBody(aTarget, hosts.a));
    expect(mine.status, await mine.clone().text()).toBe(202);
    const mineBody = (await mine.json()) as { campaign: { id: string; app_id: string | null; created_by: string } };
    expect(mineBody.campaign.app_id).toBe(w.a);
    expect(mineBody.campaign.created_by).toBe(member.userId);
    await finish(w, mineBody.campaign.id);
    await expectProblem(
      await send(member.token, w.org, "POST", "/v1/campaigns", campaignBody(orgTarget, hosts.org)),
      400,
    );
    await expectProblem(await send(member.token, w.org, "POST", "/v1/campaigns", campaignBody(bTarget, hosts.b)), 403);

    const listed = (await (await get(member.token, w.org, "/v1/campaigns")).json()) as { campaigns: { id: string }[] };
    expect(listed.campaigns.map((campaign) => campaign.id).sort()).toEqual(
      [bBody.campaign.id, mineBody.campaign.id].sort(),
    );
    const all = (await (await get(w.owner.token, w.org, "/v1/campaigns")).json()) as { campaigns: unknown[] };
    expect(all.campaigns.length).toBe(3);

    for (const sub of ["", "/requests", "/findings", "/report"]) {
      expect((await get(member.token, w.org, `/v1/campaigns/${mineBody.campaign.id}${sub}`)).status).toBe(200);
      expect((await get(member.token, w.org, `/v1/campaigns/${bBody.campaign.id}${sub}`)).status).toBe(200);
      await expectProblem(await get(member.token, w.org, `/v1/campaigns/${orgCampaign}${sub}`), 404);
    }

    // Stopping: the Member may stop A's, not B's, and never the Organization's.
    await expectProblem(await send(member.token, w.org, "POST", `/v1/campaigns/${orgCampaign}/stop`), 404);
    await expectProblem(await send(member.token, w.org, "POST", `/v1/campaigns/${bBody.campaign.id}/stop`), 403);
    const again = await send(w.adminKey, w.org, "POST", "/v1/campaigns", campaignBody(aTarget, hosts.a));
    const running = await idOf(again, "campaign");
    expect(running).not.toBe("");
    const stopped = await send(member.token, w.org, "POST", `/v1/campaigns/${running}/stop`);
    expect(stopped.status, await stopped.clone().text()).toBe(200);
  });
});
