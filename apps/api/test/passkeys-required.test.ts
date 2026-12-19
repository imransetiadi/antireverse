import {
  MeResponseSchema,
  ORGANIZATION_HEADER,
  PasskeyRegistrationOptionsSchema,
  SessionResponseSchema,
  StepUpOptionsSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, createAppFor, expectProblem, json, makeTestApi, put, type TestApi, withReason } from "./helpers.ts";
import { type SoftwareAuthenticator, softwareAuthenticator } from "./webauthn-fixtures.ts";

// Slice 24e (SC-IAM-01): when the operator requires passkeys (`requirePasskeys`, `AR_REQUIRE_PASSKEYS=1`), an Owner or
// Admin confirms sensitive acts with a passkey, not an email code. A member with no passkey yet may use a code to add the
// first one, and that code is worth nothing for the sensitive acts themselves. Default: off, as before.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const RP = "console.example.com";
const ORIGIN = "https://console.example.com";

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

describe("passkeys required for Owner and Admin (slice 24e)", () => {
  let api: TestApi;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; email: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    return { token: SessionResponseSchema.parse(await verified.json()).session.token, email };
  }

  async function setUp(email: string) {
    const owner = await signIn(email);
    const made = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(owner.token)));
    const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    return { owner, org: body.organization.id, adminKey: body.admin_key.key };
  }

  const codeStepUp = async (who: { token: string; email: string }): Promise<Response> => {
    const started = await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    if (started.status !== 202) return started;
    return api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(who.email) }, bearer(who.token)));
  };

  async function register(who: { token: string }): Promise<SoftwareAuthenticator> {
    const options = PasskeyRegistrationOptionsSchema.parse(
      await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(who.token)))).json(),
    );
    const device = softwareAuthenticator(RP, ORIGIN);
    const made = device.register(options.challenge);
    const res = await api.app.request(
      "/v1/me/passkeys",
      json(
        {
          name: "Laptop",
          id: made.id,
          client_data_json: made.clientDataJSON,
          attestation_object: made.attestationObject,
        },
        bearer(who.token),
      ),
    );
    expect(res.status).toBe(201);
    return device;
  }

  async function passkeyStepUp(token: string, device: SoftwareAuthenticator): Promise<Response> {
    const options = StepUpOptionsSchema.parse(
      await (await api.app.request("/v1/me/step-up/options", json({}, bearer(token)))).json(),
    );
    const asserted = device.assert(options.challenge);
    return api.app.request(
      "/v1/me/step-up",
      json(
        {
          id: asserted.id,
          client_data_json: asserted.clientDataJSON,
          authenticator_data: asserted.authenticatorData,
          signature: asserted.signature,
        },
        bearer(token),
      ),
    );
  }

  const makeKey = (token: string, org: string) => api.app.request("/v1/keys", json({ name: "CI" }, as(token, org)));

  beforeAll(async () => {
    api = await makeTestApi({
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
      webauthn: { rpId: RP, origin: ORIGIN, rpName: "Airverse" },
      requirePasskeys: true,
    });
  });
  afterAll(async () => {
    await api.close();
  });

  it("lets an Owner with no passkey use a code only to add the first one, not for a sensitive act", async () => {
    const { owner, org } = await setUp("k-a@example.com");
    expect((await codeStepUp(owner)).status).toBe(204);
    // The code does not confirm a sensitive act of an Owner...
    await expectProblem(await makeKey(owner.token, org), 403);
    // ...but it lets them add their first passkey.
    await register(owner);
  });

  it("refuses a code step-up to an Owner who has a passkey, and accepts the passkey", async () => {
    const { owner, org } = await setUp("k-b@example.com");
    expect((await codeStepUp(owner)).status).toBe(204);
    const device = await register(owner);
    const refused = await expectProblem(
      await api.app.request("/v1/me/step-up/code/start", json({}, bearer(owner.token))),
      403,
    );
    expect(refused.type).toContain("passkey-required");
    // A new session: the passkey confirms the sensitive act.
    const again = await signIn("k-b@example.com");
    await expectProblem(await makeKey(again.token, org), 403);
    expect((await passkeyStepUp(again.token, device)).status).toBe(204);
    expect((await makeKey(again.token, org)).status).toBe(201);
  });

  it("does not take a code that was started before the passkey was added as a step-up", async () => {
    const { owner, org } = await setUp("k-c@example.com");
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(owner.token)));
    const pending = sink.codeFor("k-c@example.com");
    const stepUp = await codeStepUp(owner);
    expect(stepUp.status).toBe(204);
    await register(owner);
    const spent = await api.app.request("/v1/me/step-up/code", json({ code: pending }, bearer(owner.token)));
    expect([401, 403]).toContain(spent.status);
    await expectProblem(await makeKey(owner.token, org), 403);
  });

  it("never asks an admin key for a passkey", async () => {
    const { adminKey } = await setUp("k-d@example.com");
    const { app } = await createAppFor(api, adminKey, { name: "Shop" });
    const res = await api.app.request(
      `/v1/apps/${app.id}/guard-switch`,
      put({ level: "on" }, withReason(bearer(adminKey))),
    );
    expect(res.status).toBe(200);
  });

  it("reports on GET /v1/me/passkeys that passkeys are required", async () => {
    const { owner } = await setUp("k-e@example.com");
    const res = await api.app.request("/v1/me/passkeys", { headers: bearer(owner.token) });
    expect(((await res.json()) as { required: boolean }).required).toBe(true);
  });

  it("needs a passkey to add a second passkey: a code step-up made before the first one is not enough", async () => {
    const { owner } = await setUp("k-f@example.com");
    expect((await codeStepUp(owner)).status).toBe(204);
    await register(owner);
    const options = await api.app.request("/v1/me/passkeys/options", json({}, bearer(owner.token)));
    await expectProblem(options, 403);
  });

  // Slice 26a: a Member with an admin grant on an App is held to passkeys like an Admin, everywhere that is enforced.
  it("holds a Member with an admin grant to passkeys, also for adding one, and leaves a viewer grant to codes", async () => {
    const { owner, org, adminKey } = await setUp("k-h@example.com");
    const { app } = await createAppFor(api, adminKey, { name: "Shop" });
    expect((await codeStepUp(owner)).status).toBe(204);
    const ownerDevice = await register(owner);
    const again = await signIn("k-h@example.com");
    expect((await passkeyStepUp(again.token, ownerDevice)).status).toBe(204);

    async function scoped(email: string, role: "admin" | "viewer") {
      await api.app.request("/v1/members/invitations", json({ email, role: "viewer" }, as(again.token, org)));
      const session = await signIn(email);
      const me = MeResponseSchema.parse(
        await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
      );
      const invitation = me.invitations.find((item) => item.organization.id === org);
      await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(session.token)));
      const userId = me.user.id;
      const changed = await api.app.request(`/v1/members/${userId}`, {
        ...json({ role: "member" }, as(again.token, org)),
        method: "PATCH",
      });
      expect(changed.status).toBe(200);
      const granted = await api.app.request(
        `/v1/members/${userId}/apps/${app.id}`,
        put({ role }, as(again.token, org)),
      );
      expect(granted.status).toBe(200);
      return session;
    }

    const adminGrant = await scoped("k-h-admin@example.com", "admin");
    expect((await codeStepUp(adminGrant)).status).toBe(204);
    await register(adminGrant);
    // The first passkey is in: a code no longer confirms anything, nor lets a second (a thief's) passkey in.
    const refused = await expectProblem(
      await api.app.request("/v1/me/step-up/code/start", json({}, bearer(adminGrant.token))),
      403,
    );
    expect(refused.type).toContain("passkey-required");

    const viewerGrant = await scoped("k-h-viewer@example.com", "viewer");
    expect((await codeStepUp(viewerGrant)).status).toBe(204);
    await register(viewerGrant);
    expect((await api.app.request("/v1/me/step-up/code/start", json({}, bearer(viewerGrant.token)))).status).toBe(202);
  });

  it("ignores the requirement where passkeys are not set up, so that nobody is locked out", async () => {
    const bare = await makeTestApi({
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
      requirePasskeys: true,
    });
    try {
      const email = "k-g@example.com";
      await bare.app.request("/v1/auth/email/start", json({ email }));
      const verified = await bare.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
      const token = SessionResponseSchema.parse(await verified.json()).session.token;
      const made = await bare.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(token)));
      const body = (await made.json()) as { organization: { id: string }; admin_key: { key: string } };
      bare.issuedKeys.push(body.admin_key.key);
      await bare.app.request("/v1/me/step-up/code/start", json({}, bearer(token)));
      await bare.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(token)));
      const res = await bare.app.request("/v1/keys", json({ name: "CI" }, as(token, body.organization.id)));
      expect(res.status).toBe(201);
    } finally {
      await bare.close();
    }
  });
});
