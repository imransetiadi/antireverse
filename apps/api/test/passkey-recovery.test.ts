import {
  ListAuditResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  PasskeyRegistrationOptionsSchema,
  PasskeysResponseSchema,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";
import { softwareAuthenticator } from "./webauthn-fixtures.ts";

// Slice 24k: an Owner resets a member's passkeys when the member lost their device. The member's sessions end too (the
// device may be in other hands), and the member can add a passkey again with an email code.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-19T09:00:00.000Z");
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

describe("resetting a member's passkeys (slice 24k)", () => {
  let api: TestApi;
  const clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string }> {
    await api.app.request("/v1/auth/email/start", json({ email }));
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id };
  }

  async function stepUp(token: string, email: string): Promise<void> {
    await api.app.request("/v1/me/step-up/code/start", json({}, bearer(token)));
    const done = await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(token)));
    expect(done.status).toBe(204);
  }

  async function addPasskey(token: string, email: string): Promise<void> {
    await stepUp(token, email);
    const options = PasskeyRegistrationOptionsSchema.parse(
      await (await api.app.request("/v1/me/passkeys/options", json({}, bearer(token)))).json(),
    );
    const made = softwareAuthenticator(RP, ORIGIN).register(options.challenge);
    const res = await api.app.request(
      "/v1/me/passkeys",
      json(
        {
          name: "Phone",
          id: made.id,
          client_data_json: made.clientDataJSON,
          attestation_object: made.attestationObject,
        },
        bearer(token),
      ),
    );
    expect(res.status).toBe(201);
  }

  async function organizationOf(token: string): Promise<string> {
    const res = await api.app.request("/v1/me/organizations", json({ name: "Acme" }, bearer(token)));
    const body = (await res.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    return body.organization.id;
  }

  async function join(email: string, org: string, owner: { token: string }, role: string) {
    await api.app.request("/v1/members/invitations", json({ email, role }, as(owner.token, org)));
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === org);
    await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(session.token)));
    return session;
  }

  const reset = (token: string, org: string, userId: string) =>
    api.app.request(`/v1/members/${userId}/passkeys/reset`, json({}, as(token, org)));
  const passkeysOf = async (token: string) =>
    PasskeysResponseSchema.parse(await (await api.app.request("/v1/me/passkeys", { headers: bearer(token) })).json())
      .passkeys;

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

  it("removes the member's passkeys and ends their sessions, and the member can start again with a code", async () => {
    const owner = await signIn("k-owner@example.com");
    await stepUp(owner.token, "k-owner@example.com");
    const org = await organizationOf(owner.token);
    const member = await join("k-member@example.com", org, owner, "admin");
    await addPasskey(member.token, "k-member@example.com");
    expect(await passkeysOf(member.token)).toHaveLength(1);

    const res = await reset(owner.token, org, member.userId);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ passkeys_removed: 1, sessions_ended: 1 });

    // The member's session is gone; a new one has no passkey, and a code adds one again.
    await expectProblem(await api.app.request("/v1/me/passkeys", { headers: bearer(member.token) }), 401);
    const again = await signIn("k-member@example.com");
    expect(await passkeysOf(again.token)).toHaveLength(0);
    await addPasskey(again.token, "k-member@example.com");
    expect(await passkeysOf(again.token)).toHaveLength(1);
  });

  it("is an Owner's act, after a step-up, on a member of the Organization, and not on oneself", async () => {
    const owner = await signIn("k2-owner@example.com");
    await stepUp(owner.token, "k2-owner@example.com");
    const org = await organizationOf(owner.token);
    const admin = await join("k2-admin@example.com", org, owner, "admin");
    const viewer = await join("k2-viewer@example.com", org, owner, "viewer");
    const outsider = await signIn("k2-outsider@example.com");

    await stepUp(admin.token, "k2-admin@example.com");
    await expectProblem(await reset(admin.token, org, viewer.userId), 403);
    await expectProblem(await reset(owner.token, org, outsider.userId), 404);
    await expectProblem(await reset(owner.token, org, owner.userId), 409);
    // Without a recent step-up, an Owner is asked first.
    const second = await signIn("k2-owner@example.com");
    expect((await expectProblem(await reset(second.token, org, viewer.userId), 403)).type).toContain("step-up");
  });

  it("refuses a member who also belongs to another Organization: a passkey is the person's, not this Organization's", async () => {
    const owner = await signIn("k4-owner@example.com");
    await stepUp(owner.token, "k4-owner@example.com");
    const org = await organizationOf(owner.token);
    const member = await join("k4-member@example.com", org, owner, "viewer");
    // The member also owns an Organization of their own, and holds a passkey.
    await stepUp(member.token, "k4-member@example.com");
    await organizationOf(member.token);
    await addPasskey(member.token, "k4-member@example.com");
    const refused = await expectProblem(await reset(owner.token, org, member.userId), 409);
    expect(refused.reason).toBe("member-in-other-organization");
    // Nothing was removed, and the member's session still works.
    expect(await passkeysOf(member.token)).toHaveLength(1);
  });

  it("writes one audit entry by the Owner, naming ids and counts, never an address", async () => {
    const owner = await signIn("k3-owner@example.com");
    await stepUp(owner.token, "k3-owner@example.com");
    const org = await organizationOf(owner.token);
    const member = await join("k3-member@example.com", org, owner, "viewer");
    await addPasskey(member.token, "k3-member@example.com");
    await reset(owner.token, org, member.userId);
    const audit = ListAuditResponseSchema.parse(
      await (await api.app.request("/v1/audit?limit=100", { headers: as(owner.token, org) })).json(),
    );
    const entries = audit.entries.filter((entry) => entry.action === "passkey.reset");
    expect(entries).toHaveLength(1);
    expect(entries[0]?.actor).toMatchObject({ kind: "user" });
    expect(entries[0]?.summary).toContain(member.userId);
    expect(JSON.stringify(audit)).not.toContain("k3-member@example.com");
  });
});
