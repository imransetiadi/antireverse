import {
  PasskeyRegistrationOptionsSchema,
  PasskeySignInOptionsSchema,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";
import { type SoftwareAuthenticator, softwareAuthenticator } from "./webauthn-fixtures.ts";

// Slice 24g (SC-IAM-01): a person signs in with a discoverable passkey instead of the email code. The challenge is
// not tied to anyone (the person is not known yet), single use and short; the assertion must carry user verification
// and the user handle of the credential's owner.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-19T09:00:00.000Z");
const RP = "console.example.com";
const ORIGIN = "https://console.example.com";
const UV = 0x05; // user present and user verified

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

describe("signing in with a passkey (slice 24g)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string) {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id, email };
  }

  /** A person with one registered passkey (the registration is confirmed by a code, as a member without a passkey). */
  async function withPasskey(email: string): Promise<{ userId: string; token: string; device: SoftwareAuthenticator }> {
    const who = await signIn(email);
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(who.token)));
    await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(who.token)));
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
    return { userId: who.userId, token: who.token, device };
  }

  const handleOf = (userId: string): string => Buffer.from(userId, "utf8").toString("base64url");

  async function options() {
    const res = await api.app.request("/v1/auth/passkey/options", json({}));
    expect(res.status).toBe(200);
    return PasskeySignInOptionsSchema.parse(await res.json());
  }

  const verify = (device: SoftwareAuthenticator, challenge: string, userId: string, flags = UV) => {
    const asserted = device.assert(challenge, { flags });
    return api.app.request(
      "/v1/auth/passkey/verify",
      json({
        id: asserted.id,
        client_data_json: asserted.clientDataJSON,
        authenticator_data: asserted.authenticatorData,
        signature: asserted.signature,
        user_handle: handleOf(userId),
      }),
    );
  };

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

  it("signs in with a registered passkey and returns a session for its owner", async () => {
    const { userId, device } = await withPasskey("g-a@example.com");
    const { challenge, rp_id } = await options();
    expect(rp_id).toBe(RP);
    const res = await verify(device, challenge, userId);
    expect(res.status).toBe(200);
    const body = SessionResponseSchema.parse(await res.json());
    expect(body.user).toEqual({ id: userId, email: "g-a@example.com" });
    expect((await api.app.request("/v1/me", { headers: bearer(body.session.token) })).status).toBe(200);
  });

  it("spends the challenge: a second use of it is refused", async () => {
    const { userId, device } = await withPasskey("g-b@example.com");
    const { challenge } = await options();
    expect((await verify(device, challenge, userId)).status).toBe(200);
    await expectProblem(await verify(device, challenge, userId), 401);
  });

  it("refuses an assertion without user verification, an expired challenge and a wrong user handle", async () => {
    const { userId, device } = await withPasskey("g-c@example.com");
    const other = await signIn("g-c-other@example.com");
    await expectProblem(await verify(device, (await options()).challenge, userId, 0x01), 401);
    const stale = (await options()).challenge;
    clock += 6 * 60_000;
    await expectProblem(await verify(device, stale, userId), 401);
    await expectProblem(await verify(device, (await options()).challenge, other.userId), 401);
  });

  it("refuses an assertion of another person's passkey even with the right user handle of the other", async () => {
    const mine = await withPasskey("g-d@example.com");
    const theirs = await signIn("g-d-other@example.com");
    const { challenge } = await options();
    await expectProblem(await verify(mine.device, challenge, theirs.userId), 401);
  });

  it("limits how many challenges one client network gets in a window, so one client cannot fill the table", async () => {
    const res = async () => api.app.request("/v1/auth/passkey/options", json({}));
    clock += 10 * 60_000; // an empty window
    for (let n = 0; n < 30; n += 1) expect((await res()).status).toBe(200);
    const refused = await expectProblem(await res(), 429);
    expect(refused.detail).toMatch(/passkey/i);
    clock += 5 * 60_000 + 1000;
    expect((await res()).status).toBe(200);
  });

  it("answers 503 where passkeys are not set up", async () => {
    const bare = await makeTestApi({ signIn: { sink } });
    try {
      await expectProblem(await bare.app.request("/v1/auth/passkey/options", json({})), 503);
    } finally {
      await bare.close();
    }
  });
});
