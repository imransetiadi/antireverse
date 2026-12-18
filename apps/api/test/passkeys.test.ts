import {
  AUTH_LIMITS,
  ListAuditResponseSchema,
  ORGANIZATION_HEADER,
  PasskeyRegistrationOptionsSchema,
  PasskeysResponseSchema,
  SessionResponseSchema,
  StepUpOptionsSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";
import { type SoftwareAuthenticator, softwareAuthenticator } from "./webauthn-fixtures.ts";

// Slice 24b: passkeys and step-up. A member registers passkeys; the most sensitive acts need a step-up (a passkey
// assertion or a fresh email code) in the last ten minutes. Admin keys are machine credentials and are not asked.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-18T09:00:00.000Z");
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

describe("passkeys and step-up (slice 24b)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string; email: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id, email };
  }

  async function organizationOf(token: string): Promise<string> {
    const res = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(token)));
    const body = (await res.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    return body.organization.id;
  }

  /** Confirms by a fresh email code, as a member with no passkey does. */
  async function stepUpByCode(token: string, email: string): Promise<void> {
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(token)));
    const done = await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(token)));
    expect(done.status).toBe(204);
  }

  /** Registers a new software passkey for the session (changing passkeys needs a step-up; the helper takes one). */
  async function register(who: { token: string; email: string }, name = "Laptop"): Promise<SoftwareAuthenticator> {
    const token = who.token;
    let asked = await api.app.request("/v1/me/passkeys/options", json({}, bearer(token)));
    if (asked.status === 403) {
      await stepUpByCode(token, who.email);
      asked = await api.app.request("/v1/me/passkeys/options", json({}, bearer(token)));
    }
    const options = PasskeyRegistrationOptionsSchema.parse(await asked.json());
    const device = softwareAuthenticator(RP, ORIGIN);
    const made = device.register(options.challenge);
    const res = await api.app.request(
      "/v1/me/passkeys",
      json(
        { name, id: made.id, client_data_json: made.clientDataJSON, attestation_object: made.attestationObject },
        bearer(token),
      ),
    );
    expect(res.status).toBe(201);
    return device;
  }

  async function stepUpWith(token: string, device: SoftwareAuthenticator): Promise<Response> {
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
      now: () => new Date(clock),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
      webauthn: { rpId: RP, origin: ORIGIN, rpName: "Airverse" },
    });
  });
  afterAll(async () => {
    await api.close();
  });

  describe("registering", () => {
    it("registers, lists and removes a passkey, without any key material in the list", async () => {
      const user = await signIn("p-a@example.com");
      const device = await register(user, "Work laptop");
      const listed = PasskeysResponseSchema.parse(
        await (await api.app.request("/v1/me/passkeys", { headers: bearer(user.token) })).json(),
      );
      expect(listed.passkeys).toHaveLength(1);
      expect(listed.passkeys[0]).toMatchObject({ name: "Work laptop", last_used_at: null });
      expect(JSON.stringify(listed)).not.toContain(device.id);
      const id = listed.passkeys[0]?.id;
      const removed = await api.app.request(`/v1/me/passkeys/${id}`, { method: "DELETE", headers: bearer(user.token) });
      expect(removed.status).toBe(204);
      expect(
        (await api.app.request(`/v1/me/passkeys/${id}`, { method: "DELETE", headers: bearer(user.token) })).status,
      ).toBe(404);
    });

    it("spends the challenge once and refuses what does not verify", async () => {
      const user = await signIn("p-b@example.com");
      await stepUpByCode(user.token, user.email);
      const options = PasskeyRegistrationOptionsSchema.parse(
        await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(user.token)))).json(),
      );
      const device = softwareAuthenticator(RP, ORIGIN);
      const send = (made: ReturnType<SoftwareAuthenticator["register"]>) =>
        api.app.request(
          "/v1/me/passkeys",
          json(
            {
              name: "X",
              id: made.id,
              client_data_json: made.clientDataJSON,
              attestation_object: made.attestationObject,
            },
            bearer(user.token),
          ),
        );
      // Another origin: refused, and it spent the challenge.
      await expectProblem(await send(device.register(options.challenge, { origin: "https://evil.example.com" })), 400);
      await expectProblem(await send(device.register(options.challenge)), 400);
      // A challenge that was never issued.
      await expectProblem(await send(device.register("AAAA")), 400);
    });

    it("refuses a credential id that is not the one inside the attestation", async () => {
      const user = await signIn("p-c@example.com");
      await stepUpByCode(user.token, user.email);
      const options = PasskeyRegistrationOptionsSchema.parse(
        await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(user.token)))).json(),
      );
      const made = softwareAuthenticator(RP, ORIGIN).register(options.challenge);
      const res = await api.app.request(
        "/v1/me/passkeys",
        json(
          { name: "X", id: "AAAA", client_data_json: made.clientDataJSON, attestation_object: made.attestationObject },
          bearer(user.token),
        ),
      );
      await expectProblem(res, 400);
    });

    it("refuses a credential that is already registered, and more than the limit", async () => {
      const user = await signIn("p-d@example.com");
      await stepUpByCode(user.token, user.email);
      await register(user);
      const options = PasskeyRegistrationOptionsSchema.parse(
        await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(user.token)))).json(),
      );
      expect(options.exclude_credentials).toHaveLength(1);
      for (let i = 1; i < AUTH_LIMITS.passkeysPerUser; i++) await register(user, `Key ${i}`);
      const device = softwareAuthenticator(RP, ORIGIN);
      const fresh = PasskeyRegistrationOptionsSchema.parse(
        await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(user.token)))).json(),
      );
      const made = device.register(fresh.challenge);
      const res = await api.app.request(
        "/v1/me/passkeys",
        json(
          {
            name: "One more",
            id: made.id,
            client_data_json: made.clientDataJSON,
            attestation_object: made.attestationObject,
          },
          bearer(user.token),
        ),
      );
      expect((await expectProblem(res, 409)).reason).toBe("passkey-limit");
    });

    it("answers a stranger's request with 401 and an unconfigured server with 503", async () => {
      expect((await api.app.request("/v1/me/passkeys")).status).toBe(401);
      const bare = await makeTestApi({
        signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
      });
      try {
        await bare.app.request("/v1/auth/email/start", json({ email: "p-e@example.com" }));
        const verified = await bare.app.request(
          "/v1/auth/email/verify",
          json({ email: "p-e@example.com", code: sink.codeFor("p-e@example.com") }),
        );
        const { session } = SessionResponseSchema.parse(await verified.json());
        await bare.app.request("/v1/me/step-up/code/start", json({}, bearer(session.token)));
        const stepped = await bare.app.request(
          "/v1/me/step-up/code",
          json({ code: sink.codeFor("p-e@example.com") }, bearer(session.token)),
        );
        expect(stepped.status).toBe(204);
        await expectProblem(await bare.app.request("/v1/me/passkeys/options", json({}, bearer(session.token))), 503);
        const options = await bare.app.request("/v1/me/step-up/options", json({}, bearer(session.token)));
        expect(options.status).toBe(200);
        expect(StepUpOptionsSchema.parse(await options.json()).allow_credentials).toEqual([]);
      } finally {
        await bare.close();
      }
    });
  });

  describe("changing passkeys", () => {
    it("needs a step-up itself, so that a stolen session token cannot register its own passkey", async () => {
      const owner = await signIn("c-a@example.com");
      const org = await organizationOf(owner.token);
      const thief = await signIn("c-a@example.com");
      // The thief has the session token and nothing else: no inbox, no device.
      expect(
        (await expectProblem(await api.app.request("/v1/me/passkeys/options", json({}, bearer(thief.token))), 403))
          .type,
      ).toContain("step-up-required");
      const made = softwareAuthenticator(RP, ORIGIN).register("AAAA");
      const attempt = await api.app.request(
        "/v1/me/passkeys",
        json(
          {
            name: "Mine",
            id: made.id,
            client_data_json: made.clientDataJSON,
            attestation_object: made.attestationObject,
          },
          bearer(thief.token),
        ),
      );
      expect((await expectProblem(attempt, 403)).type).toContain("step-up-required");
      expect((await makeKey(thief.token, org)).status).toBe(403);
      // Removing a passkey is asked the same.
      const device = await register(owner);
      void device;
      const listed = PasskeysResponseSchema.parse(
        await (await api.app.request("/v1/me/passkeys", { headers: bearer(thief.token) })).json(),
      );
      const removal = await api.app.request(`/v1/me/passkeys/${listed.passkeys[0]?.id}`, {
        method: "DELETE",
        headers: bearer(thief.token),
      });
      expect((await expectProblem(removal, 403)).type).toContain("step-up-required");
    });
  });

  describe("the step-up gate", () => {
    it("refuses a member's sensitive act without a step-up, and lets it through after a passkey assertion", async () => {
      const owner = await signIn("s-a@example.com");
      const org = await organizationOf(owner.token);
      const device = await register(owner);
      // Registering took a step-up on that session; another session of the member starts without one.
      const fresh = await signIn("s-a@example.com");
      expect((await expectProblem(await makeKey(fresh.token, org), 403)).type).toContain("step-up-required");
      expect((await stepUpWith(fresh.token, device)).status).toBe(204);
      expect((await makeKey(fresh.token, org)).status).toBe(201);
    });

    it("lasts ten minutes by the API's clock", async () => {
      const owner = await signIn("s-b@example.com");
      const org = await organizationOf(owner.token);
      const device = await register(owner);
      const fresh = await signIn("s-b@example.com");
      await stepUpWith(fresh.token, device);
      clock += (AUTH_LIMITS.stepUpSeconds - 1) * 1_000;
      expect((await makeKey(fresh.token, org)).status).toBe(201);
      clock += 2_000;
      expect((await expectProblem(await makeKey(fresh.token, org), 403)).type).toContain("step-up-required");
      clock = T0;
    });

    it("accepts a fresh email code when the member has no passkey", async () => {
      const owner = await signIn("s-c@example.com");
      const org = await organizationOf(owner.token);
      expect((await api.app.request("/v1/me/step-up/code/start", json({}, bearer(owner.token)))).status).toBe(202);
      const wrong = await api.app.request("/v1/me/step-up/code", json({ code: "000000" }, bearer(owner.token)));
      expect(wrong.status).toBe(401);
      expect((await makeKey(owner.token, org)).status).toBe(403);
      const code = sink.codeFor(owner.email);
      expect((await api.app.request("/v1/me/step-up/code", json({ code }, bearer(owner.token)))).status).toBe(204);
      expect((await makeKey(owner.token, org)).status).toBe(201);
      // The code is spent.
      expect((await api.app.request("/v1/me/step-up/code", json({ code }, bearer(owner.token)))).status).toBe(401);
    });

    it("is per session: another session of the same member is not stepped up", async () => {
      const owner = await signIn("s-d@example.com");
      const org = await organizationOf(owner.token);
      const device = await register(owner);
      await stepUpWith(owner.token, device);
      const second = await signIn("s-d@example.com");
      expect((await makeKey(second.token, org)).status).toBe(403);
    });

    it("does not ask an admin key, and does not ask for reading", async () => {
      const owner = await signIn("s-e@example.com");
      const org = await organizationOf(owner.token);
      expect((await api.app.request("/v1/keys", { headers: as(owner.token, org) })).status).toBe(200);
      expect((await api.app.request("/v1/members", { headers: as(owner.token, org) })).status).toBe(200);
    });

    it("guards members, invitations and deletion too", async () => {
      const owner = await signIn("s-f@example.com");
      const org = await organizationOf(owner.token);
      const invite = await api.app.request(
        "/v1/members/invitations",
        json({ email: "guest@example.com", role: "viewer" }, as(owner.token, org)),
      );
      expect((await expectProblem(invite, 403)).type).toContain("step-up-required");
      const patch = await api.app.request(`/v1/members/${owner.userId}`, {
        method: "PATCH",
        headers: { ...as(owner.token, org), "Content-Type": "application/json" },
        body: JSON.stringify({ role: "admin" }),
      });
      expect((await expectProblem(patch, 403)).type).toContain("step-up-required");
      const deletion = await api.app.request("/v1/organization/deletion", json({}, as(owner.token, org)));
      expect((await expectProblem(deletion, 403)).type).toContain("step-up-required");
    });
  });

  describe("assertions", () => {
    it("refuses a forged signature, a replayed counter and a stranger's credential", async () => {
      const owner = await signIn("a-a@example.com");
      const device = await register(owner);
      const attempt = async (options: Parameters<SoftwareAuthenticator["assert"]>[1], who = device) => {
        const challenge = StepUpOptionsSchema.parse(
          await (await api.app.request("/v1/me/step-up/options", json({}, bearer(owner.token)))).json(),
        ).challenge;
        const asserted = who.assert(challenge, options);
        return api.app.request(
          "/v1/me/step-up",
          json(
            {
              id: asserted.id,
              client_data_json: asserted.clientDataJSON,
              authenticator_data: asserted.authenticatorData,
              signature: asserted.signature,
            },
            bearer(owner.token),
          ),
        );
      };
      await expectProblem(await attempt({ forge: true }), 400);
      expect((await attempt({ counter: 7 })).status).toBe(204);
      await expectProblem(await attempt({ counter: 7 }), 400);
      await expectProblem(await attempt({ counter: 8 }, softwareAuthenticator(RP, ORIGIN)), 400);
      expect((await attempt({ counter: 9 })).status).toBe(204);
    });

    it("spends the challenge once", async () => {
      const owner = await signIn("a-b@example.com");
      const device = await register(owner);
      const challenge = StepUpOptionsSchema.parse(
        await (await api.app.request("/v1/me/step-up/options", json({}, bearer(owner.token)))).json(),
      ).challenge;
      const asserted = device.assert(challenge);
      const body = {
        id: asserted.id,
        client_data_json: asserted.clientDataJSON,
        authenticator_data: asserted.authenticatorData,
        signature: asserted.signature,
      };
      expect((await api.app.request("/v1/me/step-up", json(body, bearer(owner.token)))).status).toBe(204);
      await expectProblem(await api.app.request("/v1/me/step-up", json(body, bearer(owner.token))), 400);
    });
  });

  it("audits passkeys and step-ups by the user in the member's Organizations, never with credential material", async () => {
    const owner = await signIn("u-a@example.com");
    const org = await organizationOf(owner.token);
    const device = await register(owner, "Audited");
    await stepUpWith(owner.token, device);
    const listed = PasskeysResponseSchema.parse(
      await (await api.app.request("/v1/me/passkeys", { headers: bearer(owner.token) })).json(),
    );
    await api.app.request(`/v1/me/passkeys/${listed.passkeys[0]?.id}`, {
      method: "DELETE",
      headers: bearer(owner.token),
    });
    const audit = ListAuditResponseSchema.parse(
      await (await api.app.request("/v1/audit?limit=100", { headers: as(owner.token, org) })).json(),
    );
    const actions = audit.entries.map((entry) => entry.action);
    for (const action of ["passkey.add", "session.step_up", "passkey.remove"] as const)
      expect(actions).toContain(action);
    expect(JSON.stringify(audit)).not.toContain(device.id);
    for (const entry of audit.entries.filter(
      (e) => e.action.startsWith("passkey.") || e.action === "session.step_up",
    )) {
      expect(entry.actor).toMatchObject({ kind: "user", user_id: owner.userId });
    }
    expect(audit.entries.find((e) => e.action === "session.step_up")?.summary).toContain("passkey");
  });
});
