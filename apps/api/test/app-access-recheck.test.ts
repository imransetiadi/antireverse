import {
  campaignAuthorisationPhrase,
  confirmationPhrase,
  ListAlertChannelsResponseSchema,
  ListAuditResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import type { CampaignService } from "../src/campaign/runner.ts";
import { CONFLICT_DETAILS } from "../src/problem.ts";
import type { Fetcher, Resolver } from "../src/prove/verify.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";

// Slice 26j, what the review of slices 26a to 26h found in the API: access is checked again after a network lookup, a
// taken host says no more than it must, the audit log of one App shows every change to that App's rows, and an admin
// key made for one App claims no Organization.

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

describe("the access of a Member and of an App key, checked where it counts (slice 26j)", () => {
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
  const send = (token: string, org: string, method: string, path: string, body?: unknown) =>
    api.app.request(
      path,
      method === "GET"
        ? { headers: as(token, org) }
        : { ...json(body ?? {}, { ...as(token, org), ...withReason() }), method },
    );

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
  /** Runs inside the next network lookup (an alert channel's URL, or a target's DNS record), once. */
  let during: (() => Promise<void>) | null = null;
  const lookup = async () => {
    const run = during;
    during = null;
    await run?.();
  };
  const revoke = (w: World, userId: string, appId: string) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, { method: "DELETE", headers: as(w.owner.token, w.org) });
  async function adminOf(w: World, appId: string) {
    const member = await scopedMember(w);
    expect((await grant(w, member.userId, appId, "admin")).status).toBe(200);
    await stepUp(member);
    return member;
  }
  async function appKey(w: World, appId: string): Promise<{ id: string; key: string }> {
    const res = await api.app.request(
      "/v1/keys",
      json({ name: "ci", app_id: appId }, withReason(as(w.owner.token, w.org))),
    );
    expect(res.status, await res.clone().text()).toBe(201);
    const { admin_key } = (await res.json()) as { admin_key: { id: string; key: string } };
    api.issuedKeys.push(admin_key.key);
    return admin_key;
  }
  const webhook = (appId: string) => ({
    kind: "webhook",
    name: "On call",
    url: "https://hooks.example.com/on-call",
    app_id: appId,
  });
  const channelsOf = async (w: World) =>
    ListAlertChannelsResponseSchema.parse(
      await (await api.app.request("/v1/alert-channels", { headers: bearer(w.adminKey) })).json(),
    ).channels.length;
  const targetOf = async (w: World, id: string) =>
    TargetResponseSchema.parse(
      await (await api.app.request(`/v1/targets/${id}`, { headers: bearer(w.adminKey) })).json(),
    ).target;

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(T0),
      prove: {
        resolver: {
          ...resolver,
          async txt(name) {
            await lookup();
            return resolver.txt(name);
          },
        },
        fetcher,
      },
      resolve: async () => {
        await lookup();
        return [{ address: "93.184.216.34", family: 4 }];
      },
      campaigns: service,
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  describe("access that ends during a network lookup", () => {
    it("makes no alert channel for a Member whose grant was removed meanwhile", async () => {
      const w = await world();
      const member = await adminOf(w, w.a);
      during = async () => expect((await revoke(w, member.userId, w.a)).status).toBe(204);
      await expectProblem(await send(member.token, w.org, "POST", "/v1/alert-channels", webhook(w.a)), 404);
      expect(await channelsOf(w)).toBe(0);
    });

    it("makes no alert channel for a Member whose grant became a viewer's meanwhile", async () => {
      const w = await world();
      const member = await adminOf(w, w.a);
      during = async () => expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200);
      await expectProblem(await send(member.token, w.org, "POST", "/v1/alert-channels", webhook(w.a)), 403);
      expect(await channelsOf(w)).toBe(0);
    });

    it("makes no alert channel for an App's admin key that was revoked meanwhile", async () => {
      const w = await world();
      const key = await appKey(w, w.a);
      during = async () =>
        expect(
          (
            await api.app.request(`/v1/keys/${key.id}`, {
              method: "DELETE",
              headers: withReason(as(w.owner.token, w.org)),
            })
          ).status,
        ).toBe(204);
      await expectProblem(await api.app.request("/v1/alert-channels", json(webhook(w.a), bearer(key.key))), 404);
      expect(await channelsOf(w)).toBe(0);
    });

    it("records no verification for a Member whose grant was removed meanwhile", async () => {
      const w = await world();
      const member = await adminOf(w, w.a);
      const created = TargetResponseSchema.parse(
        await (
          await send(member.token, w.org, "POST", "/v1/targets", { host: "alpha.acme-shop.io", app_id: w.a })
        ).json(),
      );
      txt.set(created.verification.dns_name, [[created.verification.dns_value]]);
      during = async () => expect((await revoke(w, member.userId, w.a)).status).toBe(204);
      await expectProblem(await send(member.token, w.org, "POST", `/v1/targets/${created.target.id}/verify`), 404);
      expect(await targetOf(w, created.target.id)).toMatchObject({ status: "pending", last_checked_at: null });
    });
  });

  it("tells a Member that a host cannot be added when its target is not theirs to see, and says duplicate otherwise", async () => {
    const w = await world();
    const member = await adminOf(w, w.a);
    await ownerTarget(w, "of-beta.acme-shop.io", w.b);
    await ownerTarget(w, "of-the-organization.acme-shop.io");
    await ownerTarget(w, "of-alpha.acme-shop.io", w.a);
    const asked = async (token: string, host: string) => {
      const problem = await expectProblem(await send(token, w.org, "POST", "/v1/targets", { host, app_id: w.a }), 409);
      expect(problem.detail).toBe(CONFLICT_DETAILS[problem.reason as "target-duplicate"]);
      return problem.reason;
    };
    expect(await asked(member.token, "of-beta.acme-shop.io")).toBe("target-unavailable");
    expect(await asked(member.token, "of-the-organization.acme-shop.io")).toBe("target-unavailable");
    expect(await asked(member.token, "of-alpha.acme-shop.io")).toBe("target-duplicate");
    // Someone who sees every target is told what it is.
    expect(await asked(w.owner.token, "of-beta.acme-shop.io")).toBe("target-duplicate");
    // A viewer's grant shows the target in the list, so its host is no secret.
    expect((await grant(w, member.userId, w.b, "viewer")).status).toBe(200);
    expect(await asked(member.token, "of-beta.acme-shop.io")).toBe("target-duplicate");
  });

  it("lists every change to an App's rows under ?app_id, and none of them under another App", async () => {
    const w = await world();
    const member = await adminOf(w, w.a);
    const made = async (path: string, body: unknown, key: string) => {
      const res = await send(member.token, w.org, "POST", path, body);
      expect(res.status, await res.clone().text()).toBeLessThan(300);
      return ((await res.json()) as Record<string, { id: string }>)[key]?.id as string;
    };
    const entry = await made("/v1/allowlist", { cidr: "192.0.2.9/32", note: "x", app_id: w.a }, "entry");
    const channel = await made("/v1/alert-channels", webhook(w.a), "channel");
    await send(member.token, w.org, "POST", `/v1/alert-channels/${channel}/test`);
    const host = "tested.acme-shop.io";
    const target = await made("/v1/targets", { host, app_id: w.a }, "target");
    const { verification } = TargetResponseSchema.parse(
      await (await send(w.owner.token, w.org, "GET", `/v1/targets/${target}`)).json(),
    );
    txt.set(verification.dns_name, [[verification.dns_value]]);
    expect((await send(member.token, w.org, "POST", `/v1/targets/${target}/verify`)).status).toBe(200);
    const other = await ownerTarget(w, "other.acme-shop.io", w.a);
    expect((await send(member.token, w.org, "DELETE", `/v1/targets/${other}`)).status).toBe(204);
    await sign(w, [target]);
    const campaign = await made("/v1/campaigns", campaignBody(target, host), "campaign");
    expect((await send(member.token, w.org, "POST", `/v1/campaigns/${campaign}/stop`)).status).toBe(200);
    expect((await send(member.token, w.org, "DELETE", `/v1/allowlist/${entry}`)).status).toBe(204);
    expect((await send(member.token, w.org, "DELETE", `/v1/alert-channels/${channel}`)).status).toBe(204);
    const key = await appKey(w, w.a);
    expect(
      (
        await api.app.request(`/v1/keys/${key.id}`, {
          method: "DELETE",
          headers: withReason(as(w.owner.token, w.org)),
        })
      ).status,
    ).toBe(204);

    const actions = async (appId: string) =>
      ListAuditResponseSchema.parse(
        await (await api.app.request(`/v1/audit?limit=100&app_id=${appId}`, { headers: bearer(w.adminKey) })).json(),
      )
        .entries.map((item) => item.action)
        .filter((action) => /^(allowlist|alert_|target|campaign|key\.)/.test(action))
        .sort();
    expect(await actions(w.a)).toEqual(
      [
        "alert_channel.create",
        "alert_channel.delete",
        "alert_channel.test",
        "allowlist_entry.create",
        "allowlist_entry.delete",
        "campaign.create",
        "campaign.stop",
        "key.create",
        "key.revoke",
        "target.create",
        "target.create",
        "target.delete",
        "target.verify",
        "target.verify",
      ].sort(),
    );
    expect(await actions(w.b)).toEqual([]);
  });

  it("does not let an admin key made for one App claim the Organization", async () => {
    // An Organization with keys and no member at all: its last key-holder is asked to prove more than one App.
    const w = await world();
    const key = await appKey(w, w.a);
    await api.db.owner((q) => q.query("DELETE FROM memberships WHERE organization_id = $1", [w.org]));
    const stranger = await signIn("stranger@example.com");
    const claim = (adminKey: string) =>
      api.app.request("/v1/me/organizations/claim", json({ admin_key: adminKey }, bearer(stranger.token)));
    await expectProblem(await claim(key.key), 403);
    // The Organization's own admin key still does.
    expect((await claim(w.adminKey)).status).toBe(200);
  });
});
