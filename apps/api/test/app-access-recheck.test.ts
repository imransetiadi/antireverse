import {
  campaignAuthorisationPhrase,
  confirmationPhrase,
  LIMITS,
  ListAlertChannelsResponseSchema,
  ListAuditResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import type { CampaignService } from "../src/campaign/runner.ts";
import { openDb } from "../src/db/db.ts";
import { createNotifier } from "../src/notify/notifier.ts";
import { CONFLICT_DETAILS } from "../src/problem.ts";
import type { Fetcher, Resolver } from "../src/prove/verify.ts";
import { claimCampaign } from "../src/stores/campaigns.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";

// Slice 26j, what the review of slices 26a to 26h found in the API: access is checked again after a network lookup, a
// taken host says no more than it must, the audit log of one App shows every change to that App's rows, and an admin
// key made for one App claims no Organization.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const OPS = "o".repeat(43);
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
    const alpha = await createAppFor(api, body.admin_key.key, { name: "Alpha" });
    const b = (await createAppFor(api, body.admin_key.key, { name: "Beta" })).app.id;
    return { owner, org, a: alpha.app.id, b, env: alpha.shield_key.environment, adminKey: body.admin_key.key };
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
  /** Runs before the `at`-th transaction from now (0 is the next), once. */
  let before: { at: number; act: () => Promise<void> } | null = null;
  const clock = { ms: T0 };
  const revoke = (w: World, userId: string, appId: string) =>
    api.app.request(`/v1/members/${userId}/apps/${appId}`, { method: "DELETE", headers: as(w.owner.token, w.org) });
  async function adminOf(w: World, appId: string) {
    const member = await scopedMember(w);
    expect((await grant(w, member.userId, appId, "admin")).status).toBe(200);
    await stepUp(member);
    return member;
  }
  async function appKey(w: World, appId: string, days?: number): Promise<{ id: string; key: string }> {
    const res = await api.app.request(
      "/v1/keys",
      json(
        { name: "ci", app_id: appId, ...(days === undefined ? {} : { expires_in_days: days }) },
        withReason(as(w.owner.token, w.org)),
      ),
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
    const db = await openDb();
    const tx = db.tx.bind(db);
    db.tx = (async (scope: never, run: never) => {
      const planned = before;
      if (planned !== null && planned.at-- === 0) {
        before = null;
        await planned.act();
      }
      return tx(scope, run);
    }) as typeof db.tx;
    const now = () => new Date(clock.ms);
    const resolve = async () => {
      await lookup();
      return [{ address: "93.184.216.34", family: 4 as const }];
    };
    const email = {
      mailer: { send: async (mails: readonly unknown[]) => mails.map(() => ({ ok: true as const, code: 250 })) },
      sender: { address: "alerts@airverse.example", name: "Airverse" },
    };
    api = await makeTestApi({
      db,
      now,
      email,
      opsToken: OPS,
      // A stand-in transport: a test alert leaves no socket open and reaches nobody.
      notifier: createNotifier({ db, now, resolve, email, fetch: async () => ({ status: 200, body: null }) }),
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
      resolve,
      campaigns: service,
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  describe("access that ends while the request is under way", () => {
    const revokeKey = async (w: World, id: string) =>
      expect(
        (await api.app.request(`/v1/keys/${id}`, { method: "DELETE", headers: withReason(as(w.owner.token, w.org)) }))
          .status,
      ).toBe(204);
    const signOut = async (token: string) =>
      expect((await api.app.request("/v1/auth/sign-out", { method: "POST", headers: bearer(token) })).status).toBe(204);
    const roleOf = async (w: World, userId: string, role: string) =>
      expect((await api.app.request(`/v1/members/${userId}`, patch({ role }, as(w.owner.token, w.org)))).status).toBe(
        200,
      );

    /** How the access of the one who asks ends, and what they are told. */
    const ways: [
      string,
      number,
      (w: World) => Promise<{ headers: Record<string, string>; end: () => Promise<unknown> }>,
    ][] = [
      [
        "a Member's grant is removed",
        403,
        async (w) => {
          const member = await adminOf(w, w.a);
          return {
            headers: as(member.token, w.org),
            end: async () => expect((await revoke(w, member.userId, w.a)).status).toBe(204),
          };
        },
      ],
      [
        "a Member's grant becomes a viewer's",
        403,
        async (w) => {
          const member = await adminOf(w, w.a);
          return {
            headers: as(member.token, w.org),
            end: async () => expect((await grant(w, member.userId, w.a, "viewer")).status).toBe(200),
          };
        },
      ],
      [
        "a Member signs out",
        401,
        async (w) => {
          const member = await adminOf(w, w.a);
          return { headers: as(member.token, w.org), end: () => signOut(member.token) };
        },
      ],
      [
        "an App's admin key is revoked",
        401,
        async (w) => {
          const key = await appKey(w, w.a);
          return { headers: bearer(key.key), end: () => revokeKey(w, key.id) };
        },
      ],
      [
        "an App's admin key expires",
        401,
        async (w) => {
          const key = await appKey(w, w.a, 1);
          return {
            headers: bearer(key.key),
            end: async () => {
              clock.ms += 86_401_000;
            },
          };
        },
      ],
      [
        "an Admin becomes a Viewer",
        403,
        async (w) => {
          const admin = await scopedMember(w);
          await roleOf(w, admin.userId, "admin");
          await stepUp(admin);
          return { headers: as(admin.token, w.org), end: () => roleOf(w, admin.userId, "viewer") };
        },
      ],
      [
        "an Admin becomes a Member with a grant on the App",
        403,
        async (w) => {
          const admin = await scopedMember(w);
          await roleOf(w, admin.userId, "admin");
          await stepUp(admin);
          return {
            headers: as(admin.token, w.org),
            end: async () => {
              await roleOf(w, admin.userId, "member");
              expect((await grant(w, admin.userId, w.a, "admin")).status).toBe(200);
            },
          };
        },
      ],
    ];
    afterEach(() => {
      clock.ms = T0;
    });

    it.each(ways)("makes no alert channel when, during the lookup, %s", async (_name, status, setUp) => {
      const w = await world();
      const { headers, end } = await setUp(w);
      during = async () => void (await end());
      await expectProblem(await api.app.request("/v1/alert-channels", json(webhook(w.a), headers)), status);
      clock.ms = T0;
      expect(await channelsOf(w)).toBe(0);
    });

    it.each(ways)("publishes no Policy when, while the body arrives, %s", async (_name, status, setUp) => {
      const w = await world();
      const { headers, end } = await setUp(w);
      const text = JSON.stringify({ rules: [{ name: "late", path: "/late", methods: ["POST"], mode: "monitor" }] });
      let pulls = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          async pull(controller) {
            if (pulls++ === 0) return controller.enqueue(new TextEncoder().encode(text.slice(0, 10)));
            await end();
            controller.enqueue(new TextEncoder().encode(text.slice(10)));
            controller.close();
          },
        },
        { highWaterMark: 0 },
      );
      const path = `/v1/apps/${w.a}/policies/${w.env}`;
      const init = { method: "PUT", headers: { "content-type": "application/json", ...withReason(headers) }, body };
      await expectProblem(await api.app.request(path, { ...init, duplex: "half" } as RequestInit), status);
      expect(pulls).toBe(2);
      clock.ms = T0;
      const kept = await api.db.owner((q) => q.query("SELECT 1 FROM policy_versions WHERE app_id = $1", [w.a]));
      expect(kept.rows).toEqual([]);
    });

    // The caller is still let in, by the other App: the grant is asked again in the transaction that writes.
    it("answers a Member who still administers another App like one who cannot see this one", async () => {
      const w = await world();
      const member = await adminOf(w, w.a);
      expect((await grant(w, member.userId, w.b, "admin")).status).toBe(200);
      during = async () => expect((await revoke(w, member.userId, w.a)).status).toBe(204);
      await expectProblem(await send(member.token, w.org, "POST", "/v1/alert-channels", webhook(w.a)), 404);
      expect(await channelsOf(w)).toBe(0);

      expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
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

    it("asks again before every transaction of the writes a Member makes outside /v1/apps/:appId", async () => {
      const w = await world();
      const member = await adminOf(w, w.a);
      expect((await grant(w, member.userId, w.b, "admin")).status).toBe(200);
      const target = await ownerTarget(w, "swept.acme-shop.io", w.a);
      await sign(w, [target]);
      const running = async () => {
        const res = await send(
          w.owner.token,
          w.org,
          "POST",
          "/v1/campaigns",
          campaignBody(target, "swept.acme-shop.io"),
        );
        expect(res.status, await res.clone().text()).toBe(202);
        return ((await res.json()) as { campaign: { id: string } }).campaign.id;
      };
      const campaign = await running();
      const email = { kind: "email", name: "Team", recipients: ["team@example.com"], app_id: w.a };
      const head = async () =>
        Number(
          (
            await api.db.owner((q) =>
              q.query<{ s: string }>("SELECT max(seq) AS s FROM audit_entries WHERE organization_id = $1", [w.org]),
            )
          ).rows[0]?.s,
        );
      for (const [path, body] of [
        ["/v1/alert-channels", email],
        [`/v1/campaigns/${campaign}/stop`, {}],
      ] as const) {
        for (let at = 0; ; at++) {
          expect((await grant(w, member.userId, w.a, "admin")).status).toBe(200);
          let seq = -1;
          before = {
            at,
            act: async () => {
              expect((await revoke(w, member.userId, w.a)).status).toBe(204);
              seq = await head();
            },
          };
          const res = await send(member.token, w.org, "POST", path, body);
          before = null;
          // Written before the grant ended, or never interrupted: the sweep of this route is over.
          if (res.status < 300) {
            expect(at).toBeGreaterThan(2);
            if (seq !== -1) expect(await head()).toBe(seq);
            break;
          }
          expect([403, 404]).toContain(res.status);
          expect([path, at, await head()]).toEqual([path, at, seq]);
        }
      }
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
    const mail = await made(
      "/v1/alert-channels",
      { kind: "email", name: "Team", recipients: ["team@example.com"], app_id: w.a },
      "channel",
    );
    const { channels } = ListAlertChannelsResponseSchema.parse(
      await (await send(member.token, w.org, "GET", "/v1/alert-channels")).json(),
    );
    const recipient = channels.flatMap((item) => (item.kind === "email" ? item.recipients : []))[0]?.id;
    const resent = await send(member.token, w.org, "POST", `/v1/alert-channels/${mail}/recipients/${recipient}/resend`);
    expect(resent.status, await resent.clone().text()).toBe(202);
    // A Campaign whose run this process lost: the stop writes its end.
    const lost = await made("/v1/campaigns", campaignBody(target, host), "campaign");
    await api.db.tx({ organizationId: w.org }, (q) => claimCampaign(q, lost, new Date(T0), "203.0.113.10"));
    expect((await send(member.token, w.org, "POST", `/v1/campaigns/${lost}/stop`)).status).toBe(200);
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
        "alert_channel.create",
        "alert_channel.delete",
        "alert_channel.test",
        "alert_recipient.resend",
        "allowlist_entry.create",
        "allowlist_entry.delete",
        "campaign.create",
        "campaign.create",
        "campaign.end",
        "campaign.stop",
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

  it("bounds the body of the Campaign and operator routes like every other route's", async () => {
    const w = await world();
    const body = `{"padding":"${"x".repeat(LIMITS.bodyBytesMax)}"}`;
    const status = async (method: string, path: string, headers: Record<string, string>) =>
      (
        await api.app.request(path, {
          method,
          headers: { "content-type": "application/json", ...withReason(headers) },
          body,
        })
      ).status;
    expect(await status("POST", "/v1/campaigns", as(w.owner.token, w.org))).toBe(413);
    const operator = api.app.routes
      .filter(
        (route) => route.method === "POST" && route.path.startsWith("/v1/ops/") && route.path !== "/v1/ops/vitals",
      )
      .map((route) => route.path.replace(":appId", w.a));
    expect(new Set(operator).size).toBeGreaterThan(6);
    for (const path of new Set(operator)) expect([path, await status("POST", path, bearer(OPS))]).toEqual([path, 413]);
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
