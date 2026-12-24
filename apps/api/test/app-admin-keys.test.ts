import {
  type ApiKeysResponse,
  campaignAuthorisationPhrase,
  confirmationPhrase,
  SessionResponseSchema,
  TargetResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import type { CampaignService } from "../src/campaign/runner.ts";
import type { Fetcher, Resolver } from "../src/prove/verify.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, type TestApi, withReason } from "./helpers.ts";

// Slice 26g: an admin key can be made for one App. It acts like a Member with an admin grant on that App: it reaches
// that App's resources and the App-keyed routes of slices 26c to 26f, and nothing of the Organization or other Apps.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-11-16T10:00:00.000Z");

describe("admin keys scoped to an App (slice 26g)", () => {
  let api: TestApi;
  let n = 0;
  const mailed: { address: string; code: string }[] = [];
  const sink: CodeSink = { send: (address, code) => void mailed.push({ address, code }) };
  const codeFor = (address: string) => mailed.filter((mail) => mail.address === address).at(-1)?.code ?? "";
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

  async function world() {
    n += 1;
    const email = `k${n}-owner@example.com`;
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: codeFor(email) }));
    const session = SessionResponseSchema.parse(await verified.json());
    const token = session.session.token;
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(token)));
    await api.app.request("/v1/me/step-up/code", json({ code: codeFor(email) }, bearer(token)));
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    const org = body.organization.id;
    const a = (await createAppFor(api, body.admin_key.key, { name: "Alpha" })).app.id;
    const b = (await createAppFor(api, body.admin_key.key, { name: "Beta" })).app.id;
    return { token, org, a, b, adminKey: body.admin_key.key };
  }
  type World = Awaited<ReturnType<typeof world>>;

  const ownerHeaders = (w: World) => ({ ...bearer(w.token), "x-airverse-organization": w.org });
  async function makeKey(w: World, app?: string, name = "ci") {
    const res = await api.app.request(
      "/v1/keys",
      json({ name, ...(app === undefined ? {} : { app_id: app }) }, { ...ownerHeaders(w), ...withReason() }),
    );
    return res;
  }
  async function scopedKey(w: World, app: string): Promise<{ key: string; id: string }> {
    const res = await makeKey(w, app);
    expect(res.status, await res.clone().text()).toBe(201);
    const body = (await res.json()) as { admin_key: { key: string; id: string; app_id: string | null } };
    expect(body.admin_key.app_id).toBe(app);
    api.issuedKeys.push(body.admin_key.key);
    return { key: body.admin_key.key, id: body.admin_key.id };
  }
  const send = (key: string, method: string, path: string, body?: unknown) =>
    api.app.request(path, { ...json(body ?? {}, { ...bearer(key), ...withReason() }), method });
  const get = (key: string, path: string) => api.app.request(path, { headers: bearer(key) });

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

  it("makes a key for an App of the Organization only, and lists it with its App", async () => {
    const w = await world();
    await expectProblem(await makeKey(w, "app_000000000000000000000000"), 404);
    const k = await scopedKey(w, w.a);
    const listed = (await (await api.app.request("/v1/keys", { headers: ownerHeaders(w) })).json()) as ApiKeysResponse;
    expect(listed.keys.find((key) => key.id === k.id)?.app_id).toBe(w.a);
    const plain = await makeKey(w, undefined, "org-wide");
    expect(plain.status).toBe(201);
    expect(((await plain.json()) as { admin_key: { app_id: unknown } }).admin_key.app_id).toBeNull();
  });

  it("reaches its own App and nothing else of the Organization", async () => {
    const w = await world();
    const k = await scopedKey(w, w.a);
    const apps = (await (await get(k.key, "/v1/apps")).json()) as { apps: { id: string }[] };
    expect(apps.apps.map((app) => app.id)).toEqual([w.a]);
    expect((await get(k.key, `/v1/apps/${w.a}`)).status).toBe(200);
    await expectProblem(await get(k.key, `/v1/apps/${w.b}`), 403);
    expect((await get(k.key, `/v1/apps/${w.a}/setup`)).status).toBe(200);
    await expectProblem(await get(k.key, `/v1/apps/${w.b}/setup`), 403);
    for (const path of ["/v1/keys", "/v1/members", "/v1/audit", "/v1/rules-of-engagement", "/v1/organization/export"]) {
      await expectProblem(await get(k.key, path), 403);
    }
    // The organization-wide admin key still reaches everything.
    expect((await get(w.adminKey, "/v1/keys")).status).toBe(200);
  });

  it("adds and verifies targets of its App, runs a Campaign on one, and cannot tag another App", async () => {
    const w = await world();
    const k = await scopedKey(w, w.a);
    await expectProblem(await send(k.key, "POST", "/v1/targets", { host: "noapp.acme-shop.io" }), 403);
    await expectProblem(await send(k.key, "POST", "/v1/targets", { host: "onb.acme-shop.io", app_id: w.b }), 404);
    const mine = await send(k.key, "POST", "/v1/targets", { host: "alpha.acme-shop.io", app_id: w.a });
    expect(mine.status, await mine.clone().text()).toBe(201);
    const created = TargetResponseSchema.parse(await mine.json());
    txt.set(created.verification.dns_name, [[created.verification.dns_value]]);
    expect((await send(k.key, "POST", `/v1/targets/${created.target.id}/verify`)).status).toBe(200);

    const orgWide = TargetResponseSchema.parse(
      await (await api.app.request("/v1/targets", json({ host: "org.acme-shop.io" }, bearer(w.adminKey)))).json(),
    );
    const listed = (await (await get(k.key, "/v1/targets")).json()) as { targets: { id: string }[] };
    expect(listed.targets.map((target) => target.id)).toEqual([created.target.id]);
    await expectProblem(await get(k.key, `/v1/targets/${orgWide.target.id}`), 404);

    const signed = await api.app.request(
      "/v1/rules-of-engagement",
      json(
        {
          scope: [created.target.id],
          exclusions: [],
          intensity: "safe-active",
          window: { days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], from: "00:00", to: "24:00" },
          contacts: ["security@acme.test"],
          confirm: confirmationPhrase("safe-active"),
        },
        { ...bearer(w.adminKey), ...withReason() },
      ),
    );
    expect(signed.status).toBe(201);
    const campaign = await send(k.key, "POST", "/v1/campaigns", {
      target_id: created.target.id,
      intensity: "passive",
      confirm: campaignAuthorisationPhrase("alpha.acme-shop.io"),
      staging: true,
    });
    expect(campaign.status, await campaign.clone().text()).toBe(202);
    expect(((await campaign.json()) as { campaign: { app_id: string } }).campaign.app_id).toBe(w.a);
  });

  it("stops working when revoked", async () => {
    const w = await world();
    const k = await scopedKey(w, w.a);
    expect((await get(k.key, "/v1/apps")).status).toBe(200);
    const revoked = await api.app.request(`/v1/keys/${k.id}`, {
      method: "DELETE",
      headers: { ...ownerHeaders(w), ...withReason() },
    });
    expect(revoked.status).toBe(204);
    await expectProblem(await get(k.key, "/v1/apps"), 401);
  });
});
