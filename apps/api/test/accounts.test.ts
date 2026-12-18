import {
  ADMIN_KEY_PATTERN,
  AUTH_LIMITS,
  CLIENT_ADDRESS_HEADER,
  ClaimOrganizationResponseSchema,
  CreateOrganizationResponseSchema,
  ListAuditResponseSchema,
  MembersResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { generateKey } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import {
  bearer,
  createAppFor,
  createOrganization,
  expectProblem,
  json,
  makeTestApi,
  put,
  sseReader,
  type TestApi,
  within,
  withReason,
} from "./helpers.ts";

// Slice 24a, steps C and D: sign-in by a one-time code mailed to the address, sessions, and the member principal.
// - `POST /v1/auth/email/start` mails a code (202) within the caps; `POST /v1/auth/email/verify` trades it for a
//   session token, once. Every failed verification answers the same 401.
// - A session token with `X-Airverse-Organization` acts on every admin route of an Organization the user is a member
//   of, exactly where an admin key of it would; the audit log names the user.
// - The admin key keeps working everywhere it did.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-10T09:00:00.000Z");

interface Mailed {
  address: string;
  code: string;
}

function recordingSink(): CodeSink & { mailed: Mailed[]; codeFor(address: string): string } {
  const mailed: Mailed[] = [];
  return {
    mailed,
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

function member(token: string, organizationId: string): Record<string, string> {
  return { ...bearer(token), [ORGANIZATION_HEADER]: organizationId };
}

describe("user accounts (slice 24a)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string }> {
    const started = await api.app.request("/v1/auth/email/start", json({ email }));
    expect(started.status).toBe(202);
    const verified = await api.app.request(
      "/v1/auth/email/verify",
      json({ email, code: sink.codeFor(email.trim().toLowerCase()) }),
    );
    expect(verified.status).toBe(200);
    const body = SessionResponseSchema.parse(await verified.json());
    return { token: body.session.token, userId: body.user.id };
  }

  async function createMine(token: string, name: string): Promise<string> {
    const res = await api.app.request("/v1/me/organizations", json({ name }, bearer(token)));
    expect(res.status).toBe(201);
    const created = CreateOrganizationResponseSchema.parse(await res.json());
    adminKeys.set(created.organization.id, created.admin_key.key);
    api.issuedKeys.push(created.admin_key.key);
    return created.organization.id;
  }

  beforeAll(async () => {
    // The client network's cap is lifted here: requests made with app.request have no address, so all of them count
    // as one client. Its own tests below set it.
    api = await makeTestApi({
      now: () => new Date(clock),
      signIn: { sink, codesPerDay: 40, codesPerClientPerDay: 1_000 },
    });
  });

  afterAll(async () => {
    await api.close();
  });

  describe("sign-in", () => {
    it("mails a code and trades it for a session, once", async () => {
      const start = await api.app.request("/v1/auth/email/start", json({ email: "  Ana@Example.com " }));
      expect(start.status).toBe(202);
      expect(sink.mailed.at(-1)?.address).toBe("ana@example.com");
      const code = sink.codeFor("ana@example.com");
      expect(code).toMatch(/^[0-9]{6}$/);

      const res = await api.app.request("/v1/auth/email/verify", json({ email: "ana@example.com", code }));
      expect(res.status).toBe(200);
      const body = SessionResponseSchema.parse(await res.json());
      expect(body.user.email).toBe("ana@example.com");
      expect(Date.parse(body.session.expires_at)).toBe(clock + AUTH_LIMITS.sessionAbsoluteSeconds * 1_000);

      const again = await api.app.request("/v1/auth/email/verify", json({ email: "ana@example.com", code }));
      expect((await expectProblem(again, 401)).type).toMatch(/sign-in-failed$/);
    });

    it("answers every failed verification with the same 401", async () => {
      await api.app.request("/v1/auth/email/start", json({ email: "ben@example.com" }));
      const code = sink.codeFor("ben@example.com");
      const wrong = code === "000000" ? "000001" : "000000";
      const unknown = await expectProblem(
        await api.app.request("/v1/auth/email/verify", json({ email: "nobody@example.com", code })),
        401,
      );
      const guessed = await expectProblem(
        await api.app.request("/v1/auth/email/verify", json({ email: "ben@example.com", code: wrong })),
        401,
      );
      expect(guessed).toEqual(unknown);
    });

    it("refuses a malformed address or code", async () => {
      await expectProblem(await api.app.request("/v1/auth/email/start", json({ email: "not-an-address" })), 400);
      await expectProblem(
        await api.app.request("/v1/auth/email/verify", json({ email: "ana@example.com", code: "12345" })),
        400,
      );
    });

    it("mails at most five codes per address per hour", async () => {
      const email = "capped@example.com";
      for (let i = 0; i < AUTH_LIMITS.codesPerAddressPerHour; i++) {
        expect((await api.app.request("/v1/auth/email/start", json({ email }))).status).toBe(202);
      }
      const refused = await api.app.request("/v1/auth/email/start", json({ email }));
      await expectProblem(refused, 429);
      expect(Number(refused.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(sink.mailed.filter((mail) => mail.address === email)).toHaveLength(AUTH_LIMITS.codesPerAddressPerHour);
    });

    it("says when the service's daily cap refused a code, apart from the address's hourly cap", async () => {
      const capped = await makeTestApi({
        now: () => new Date(clock),
        signIn: { sink: recordingSink(), codesPerDay: 2 },
      });
      try {
        for (const email of ["one@example.com", "two@example.com"]) {
          expect((await capped.app.request("/v1/auth/email/start", json({ email }))).status).toBe(202);
        }
        const refused = await capped.app.request("/v1/auth/email/start", json({ email: "three@example.com" }));
        const body = await expectProblem(refused, 429);
        expect(refused.headers.get("retry-after")).toBe("86400");
        expect(body.type).toMatch(/too-many-requests$/);
        expect(body.detail).toBe(
          "This service has sent as many sign-in codes as it sends in a day. Try again after the time in Retry-After.",
        );
      } finally {
        await capped.close();
      }
    });

    it("refuses an address past its daily cap with its own detail, though its hourly cap has room", async () => {
      let now = clock;
      const capped = await makeTestApi({
        now: () => new Date(now),
        signIn: { sink: recordingSink(), codesPerAddressPerDay: 2 },
      });
      try {
        const email = "daily-route@example.com";
        for (let i = 0; i < 2; i++) {
          expect((await capped.app.request("/v1/auth/email/start", json({ email }))).status).toBe(202);
          now += 2 * 3_600_000;
        }
        const refused = await capped.app.request("/v1/auth/email/start", json({ email }));
        const body = await expectProblem(refused, 429);
        expect(refused.headers.get("retry-after")).toBe("86400");
        expect(body.type).toMatch(/too-many-requests$/);
        expect(body.detail).toBe(
          "This address has had as many sign-in codes as it gets in a day. Try again after the time in Retry-After.",
        );
        expect((await capped.app.request("/v1/auth/email/start", json({ email: "else@example.com" }))).status).toBe(
          202,
        );
      } finally {
        await capped.close();
      }
    });

    describe("the client network's daily cap", () => {
      let peer: string | undefined;
      let capped: TestApi;
      const CLIENT_DETAIL =
        "This network has asked for as many sign-in codes as one network gets in a day. Try again after the time in Retry-After.";

      async function start(email: string, forwarded?: string): Promise<Response> {
        const headers: Record<string, string> = forwarded === undefined ? {} : { [CLIENT_ADDRESS_HEADER]: forwarded };
        return capped.app.request("/v1/auth/email/start", json({ email }, headers));
      }

      beforeAll(async () => {
        capped = await makeTestApi({
          now: () => new Date(clock),
          clientAddress: () => peer,
          signIn: { sink: recordingSink(), codesPerClientPerDay: 2 },
        });
      });

      afterAll(async () => {
        await capped.close();
      });

      it("counts the caller's network across addresses, with its own detail", async () => {
        peer = "198.51.100.7";
        expect((await start("c1@example.com")).status).toBe(202);
        expect((await start("c2@example.com")).status).toBe(202);
        // Another address in the same /24 is the same network.
        peer = "198.51.100.200";
        const refused = await start("c3@example.com");
        const body = await expectProblem(refused, 429);
        expect(refused.headers.get("retry-after")).toBe("86400");
        expect(body.detail).toBe(CLIENT_DETAIL);
        // Another network is not limited by this one.
        peer = "2001:db8:aa::1";
        expect((await start("c3@example.com")).status).toBe(202);
      });

      it("takes the visitor's address that a caller on loopback forwards, such as the Console", async () => {
        peer = "127.0.0.1";
        expect((await start("f1@example.com", "203.0.113.5")).status).toBe(202);
        expect((await start("f2@example.com", "203.0.113.6")).status).toBe(202);
        await expectProblem(await start("f3@example.com", "203.0.113.9"), 429);
        // Another visitor behind the same Console is another network.
        expect((await start("f3@example.com", "192.0.2.44")).status).toBe(202);
      });

      it("ignores the forwarded address from a caller that is not on loopback", async () => {
        peer = "192.0.2.10";
        // 192.0.2.0/24 has one code from the test before; one more fills it, whatever the header says.
        expect((await start("g1@example.com", "203.0.200.1")).status).toBe(202);
        await expectProblem(await start("g2@example.com", "203.0.201.1"), 429);
      });

      it("counts a loopback caller's own address when its forwarded value is not an address", async () => {
        peer = "::1";
        expect((await start("h1@example.com", "not an address")).status).toBe(202);
        expect((await start("h2@example.com", "")).status).toBe(202);
        await expectProblem(await start("h3@example.com", "203.0.113.0/24"), 429);
      });
    });

    it("ends a session after twelve idle hours", async () => {
      const { token } = await signIn("idle@example.com");
      expect((await api.app.request("/v1/me", { headers: bearer(token) })).status).toBe(200);
      clock += AUTH_LIMITS.sessionIdleSeconds * 1_000 + 1_000;
      try {
        await expectProblem(await api.app.request("/v1/me", { headers: bearer(token) }), 401);
      } finally {
        clock = T0;
      }
    });

    it("signs out: the token stops working", async () => {
      const { token } = await signIn("leaving@example.com");
      const out = await api.app.request("/v1/auth/sign-out", { method: "POST", headers: bearer(token) });
      expect(out.status).toBe(204);
      await expectProblem(await api.app.request("/v1/me", { headers: bearer(token) }), 401);
    });
  });

  describe("without a way to mail codes", () => {
    it("answers 503 sign-in-unavailable", async () => {
      const bare = await makeTestApi();
      try {
        const res = await bare.app.request("/v1/auth/email/start", json({ email: "ana@example.com" }));
        expect((await expectProblem(res, 503)).type).toMatch(/sign-in-unavailable$/);
      } finally {
        await bare.close();
      }
    });
  });

  describe("Organizations of a user", () => {
    it("starts with none, then lists the one the user creates, as its Owner", async () => {
      const { token } = await signIn("owner@example.com");
      const me = MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(token) })).json());
      expect(me.organizations).toEqual([]);
      expect(me.user.email).toBe("owner@example.com");

      const res = await api.app.request("/v1/me/organizations", json({ name: "Owner Co" }, bearer(token)));
      expect(res.status).toBe(201);
      const created = CreateOrganizationResponseSchema.parse(await res.json());
      expect(created.admin_key.key).toMatch(ADMIN_KEY_PATTERN);

      const after = MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(token) })).json());
      expect(after.organizations).toEqual([{ id: created.organization.id, name: "Owner Co", role: "owner" }]);
    });

    it("refuses /v1/me to an admin key and to no credential", async () => {
      const { admin_key } = await createOrganization(api, "Keyed");
      await expectProblem(await api.app.request("/v1/me", { headers: bearer(admin_key.key) }), 401);
      await expectProblem(await api.app.request("/v1/me"), 401);
    });

    it("claims an Organization made before accounts with its admin key, once", async () => {
      const legacy = await createOrganization(api, "Legacy");
      const first = await signIn("claimer@example.com");
      const res = await api.app.request(
        "/v1/me/organizations/claim",
        json({ admin_key: legacy.admin_key.key }, bearer(first.token)),
      );
      expect(res.status).toBe(200);
      expect(ClaimOrganizationResponseSchema.parse(await res.json()).organization).toEqual({
        id: legacy.organization.id,
        name: "Legacy",
        role: "owner",
      });

      const second = await signIn("latecomer@example.com");
      const conflict = await expectProblem(
        await api.app.request(
          "/v1/me/organizations/claim",
          json({ admin_key: legacy.admin_key.key }, bearer(second.token)),
        ),
        409,
      );
      expect(conflict.reason).toBe("organization-claimed");

      const audit = ListAuditResponseSchema.parse(
        await (
          await api.app.request("/v1/audit?action=organization.claim", {
            headers: member(first.token, legacy.organization.id),
          })
        ).json(),
      );
      expect(audit.entries.map((entry) => entry.actor)).toEqual([{ kind: "user", user_id: first.userId }]);
    });

    it("writes a sign-in entry, by the user, into each Organization they are a member of", async () => {
      const first = await signIn("returning@example.com");
      const one = await createMine(first.token, "Returning One");
      const two = await createMine(first.token, "Returning Two");
      const again = await signIn("returning@example.com");
      expect(again.userId).toBe(first.userId);
      for (const organizationId of [one, two]) {
        const audit = ListAuditResponseSchema.parse(
          await (
            await api.app.request("/v1/audit?action=user.sign_in", { headers: member(again.token, organizationId) })
          ).json(),
        );
        expect(audit.entries).toHaveLength(1);
        expect(audit.entries[0]).toMatchObject({
          actor: { kind: "user", user_id: first.userId },
          target: { kind: "organization", id: organizationId },
        });
        // The address is never in the chain.
        expect(JSON.stringify(audit.entries)).not.toContain("returning@example.com");
      }
    });

    it("refuses a claim with a key that is not an admin key of an Organization", async () => {
      const { token } = await signIn("guesser@example.com");
      const res = await api.app.request(
        "/v1/me/organizations/claim",
        json({ admin_key: generateKey("admin").key }, bearer(token)),
      );
      await expectProblem(res, 403);
    });
  });

  describe("a member on the admin routes", () => {
    let owner: { token: string; userId: string };
    let orgId: string;
    let otherOrgId: string;

    beforeAll(async () => {
      owner = await signIn("member@example.com");
      orgId = await createMine(owner.token, "Member Co");
      const stranger = await signIn("stranger@example.com");
      otherOrgId = await createMine(stranger.token, "Stranger Co");
    });

    /** Slice 24b2: the sensitive acts ask for a fresh email code first. */
    const stepUp = async (): Promise<void> => {
      await api.app.request("/v1/me/step-up/code/start", json({}, bearer(owner.token)));
      const done = await api.app.request(
        "/v1/me/step-up/code",
        json({ code: sink.codeFor("member@example.com") }, bearer(owner.token)),
      );
      expect(done.status).toBe(204);
    };

    it("acts where an admin key of the Organization would", async () => {
      const res = await api.app.request("/v1/organization", { headers: member(owner.token, orgId) });
      expect(res.status).toBe(200);
      expect(((await res.json()) as { organization: { id: string } }).organization.id).toBe(orgId);
    });

    it("needs the Organization header, well formed", async () => {
      await expectProblem(await api.app.request("/v1/organization", { headers: bearer(owner.token) }), 400);
      await expectProblem(await api.app.request("/v1/organization", { headers: member(owner.token, "org_nope") }), 400);
    });

    it("cannot act in an Organization it is not a member of", async () => {
      await expectProblem(await api.app.request("/v1/organization", { headers: member(owner.token, otherOrgId) }), 403);
      await expectProblem(await api.app.request("/v1/apps", { headers: member(owner.token, otherOrgId) }), 403);
    });

    it("is named in the audit log by its user id", async () => {
      const created = await api.app.request("/v1/apps", json({ name: "Shop" }, member(owner.token, orgId)));
      expect(created.status).toBe(201);
      const audit = ListAuditResponseSchema.parse(
        await (await api.app.request("/v1/audit?action=app.create", { headers: member(owner.token, orgId) })).json(),
      );
      expect(audit.entries.map((entry) => entry.actor)).toEqual([{ kind: "user", user_id: owner.userId }]);
      const verify = await (await api.app.request("/v1/audit/verify", { headers: member(owner.token, orgId) })).json();
      expect((verify as { verify: { valid: boolean } }).verify.valid).toBe(true);
    });

    it("throws and lifts safe mode as a user", async () => {
      const { app } = await createAppFor(api, await adminKeyOf(orgId), { name: "Safe" });
      const path = `/v1/apps/${app.id}/environments/production/safe-mode`;
      await stepUp();
      const on = await api.app.request(path, put({ on: true }, withReason(member(owner.token, orgId))));
      expect(on.status).toBe(200);
      const off = await api.app.request(path, put({ on: false }, withReason(member(owner.token, orgId))));
      expect(off.status).toBe(200);
    });

    it("sets the Guard switch as a user", async () => {
      const { app } = await createAppFor(api, await adminKeyOf(orgId), { name: "Guarded" });
      await stepUp();
      const res = await api.app.request(
        `/v1/apps/${app.id}/guard-switch`,
        put({ level: "off" }, withReason(member(owner.token, orgId))),
      );
      expect(res.status).toBe(200);
    });

    it("publishes a Policy as a user, and rolls it back", async () => {
      const { app } = await createAppFor(api, await adminKeyOf(orgId), { name: "Ruled" });
      const path = `/v1/apps/${app.id}/policies/development`;
      const rule = {
        name: "Login protection",
        path: "/login",
        methods: ["POST"],
        limit: { requests: 10, window_s: 300, key: "ip", count: "failures" },
      };
      const published = await api.app.request(path, put({ rules: [rule] }, withReason(member(owner.token, orgId))));
      expect(published.status).toBe(201);
      const rolledBack = await api.app.request(
        `${path}/rollback`,
        json({ version: 1 }, withReason(member(owner.token, orgId))),
      );
      expect(rolledBack.status).toBe(201);
    });

    it("lists the Organization's members", async () => {
      const res = await api.app.request("/v1/members", { headers: member(owner.token, orgId) });
      expect(res.status).toBe(200);
      expect(MembersResponseSchema.parse(await res.json()).members).toEqual([
        expect.objectContaining({ user_id: owner.userId, email: "member@example.com", role: "owner" }),
      ]);
    });

    it("keeps the admin key working beside the session", async () => {
      expect((await api.app.request("/v1/organization", { headers: bearer(await adminKeyOf(orgId)) })).status).toBe(
        200,
      );
    });

    it("is refused once the Organization's deletion is pending, like a key", async () => {
      const doomed = await createMine(owner.token, "Doomed Co");
      // Slice 24b: requesting a deletion needs a step-up: confirm with a fresh email code.
      await api.app.request("/v1/me/step-up/code/start", json({}, bearer(owner.token)));
      const stepped = await api.app.request(
        "/v1/me/step-up/code",
        json({ code: sink.codeFor("member@example.com") }, bearer(owner.token)),
      );
      expect(stepped.status).toBe(204);
      const requested = await api.app.request(
        "/v1/organization/deletion",
        json({ confirm_name: "Doomed Co" }, withReason(member(owner.token, doomed))),
      );
      expect(requested.status).toBe(201);
      const refused = await expectProblem(
        await api.app.request("/v1/apps", { headers: member(owner.token, doomed) }),
        403,
      );
      expect(refused.type).toMatch(/organization-deletion-pending$/);
    });
  });

  it("does not take a session on a Shield key's route", async () => {
    const { token } = await signIn("shield@example.com");
    await expectProblem(await api.app.request("/v1/policy-bundle", { headers: bearer(token) }), 401);
  });

  describe("a member's live Event stream", () => {
    it("stays open while the session lives and ends at the first heartbeat after sign-out", async () => {
      const streaming = await makeTestApi({ now: () => new Date(clock), heartbeatMs: 20, signIn: { sink } });
      try {
        const email = "stream@example.com";
        await streaming.app.request("/v1/auth/email/start", json({ email }));
        const verified = await streaming.app.request(
          "/v1/auth/email/verify",
          json({ email, code: sink.codeFor(email) }),
        );
        const { token } = SessionResponseSchema.parse(await verified.json()).session;
        const created = await streaming.app.request("/v1/me/organizations", json({ name: "Stream Co" }, bearer(token)));
        const { organization, admin_key } = CreateOrganizationResponseSchema.parse(await created.json());
        const { app } = await createAppFor(streaming, admin_key.key, { name: "Live" });

        const res = await streaming.app.request(`/v1/apps/${app.id}/events/stream`, {
          headers: member(token, organization.id),
        });
        expect(res.status).toBe(200);
        const sse = sseReader(res.body as ReadableStream<Uint8Array>);
        expect(await within(sse.next(), 2_000, "connected")).toBe(": connected");
        expect(await within(sse.next(), 2_000, "a heartbeat")).toBe(": heartbeat");

        await streaming.app.request("/v1/auth/sign-out", { method: "POST", headers: bearer(token) });
        let closed = "still open";
        for (let i = 0; i < 50; i++) {
          const frame = await within(sse.next(), 2_000, "a frame").catch((error: Error) => `closed: ${error.message}`);
          if (frame.startsWith("closed")) {
            closed = frame;
            break;
          }
        }
        expect(closed).toBe("closed: The stream ended.");
        expect(streaming.bus.count(organization.id)).toBe(0);
      } finally {
        await streaming.close();
      }
    });

    it("does not keep the session alive: its heartbeats are not use, so it ends twelve idle hours after the last request", async () => {
      const streaming = await makeTestApi({ now: () => new Date(clock), heartbeatMs: 20, signIn: { sink } });
      try {
        const email = "idle-stream@example.com";
        await streaming.app.request("/v1/auth/email/start", json({ email }));
        const verified = await streaming.app.request(
          "/v1/auth/email/verify",
          json({ email, code: sink.codeFor(email) }),
        );
        const { token } = SessionResponseSchema.parse(await verified.json()).session;
        const created = await streaming.app.request("/v1/me/organizations", json({ name: "Idle Co" }, bearer(token)));
        const { organization, admin_key } = CreateOrganizationResponseSchema.parse(await created.json());
        const { app } = await createAppFor(streaming, admin_key.key, { name: "Live" });
        const res = await streaming.app.request(`/v1/apps/${app.id}/events/stream`, {
          headers: member(token, organization.id),
        });
        expect(res.status).toBe(200);
        const sse = sseReader(res.body as ReadableStream<Uint8Array>);
        expect(await within(sse.next(), 2_000, "connected")).toBe(": connected");

        // Eleven hours with only heartbeats, twice: 22 hours since the last request.
        let closed = "still open";
        for (const _ of [1, 2]) {
          clock += 11 * 3_600_000;
          for (let i = 0; i < 3 && closed === "still open"; i++) {
            const frame = await within(sse.next(), 2_000, "a frame").catch(
              (error: Error) => `closed: ${error.message}`,
            );
            if (frame.startsWith("closed")) closed = frame;
          }
        }
        expect(closed).toBe("closed: The stream ended.");
        await expectProblem(
          await streaming.app.request("/v1/organization", { headers: member(token, organization.id) }),
          401,
        );
      } finally {
        clock = T0;
        await streaming.close();
      }
    });
  });

  it("logs neither a code nor a session token", async () => {
    const { token } = await signIn("quiet@example.com");
    await api.app.request("/v1/me", { headers: bearer(token) });
    const codes = sink.mailed.map((mail) => mail.code);
    for (const line of api.logger.lines) {
      expect(line).not.toContain(token);
      expect(line).not.toContain(token.slice(4));
      for (const code of codes) expect(line).not.toMatch(new RegExp(`\\b${code}\\b`));
    }
  });

  // The admin keys the tests above create through a session, kept by Organization: createMine returns only the id.
  const adminKeys = new Map<string, string>();
  async function adminKeyOf(organizationId: string): Promise<string> {
    const key = adminKeys.get(organizationId);
    if (key === undefined) throw new Error(`No admin key kept for ${organizationId}.`);
    return key;
  }
});
