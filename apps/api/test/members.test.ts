import {
  AcceptInvitationResponseSchema,
  AUTH_LIMITS,
  CreateInvitationResponseSchema,
  InvitationsResponseSchema,
  ListAuditResponseSchema,
  MembersResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  SessionResponseSchema,
} from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { CodeSink } from "../src/auth/sign-in.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 24c1: roles Owner, Admin and Viewer, and invitations. An Owner invites an address; the person signs in with it
// and accepts; the role then decides what the member may do. No mail, no token: the sign-in code proves the address.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

const T0 = Date.parse("2026-12-18T09:00:00.000Z");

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

describe("roles and invitations (slice 24c1)", () => {
  let api: TestApi;
  let clock = T0;
  const sink = recordingSink();

  async function signIn(email: string): Promise<{ token: string; userId: string }> {
    expect((await api.app.request("/v1/auth/email/start", json({ email }))).status).toBe(202);
    const verified = await api.app.request("/v1/auth/email/verify", json({ email, code: sink.codeFor(email) }));
    expect(verified.status).toBe(200);
    const body = SessionResponseSchema.parse(await verified.json());
    await stepUp(body.session.token, email);
    return { token: body.session.token, userId: body.user.id };
  }

  /** Slice 24b: the sensitive acts of a member need a step-up; the tests confirm with a fresh email code. */
  async function stepUp(token: string, email: string): Promise<void> {
    expect((await api.app.request("/v1/me/step-up/code/start", json({}, bearer(token)))).status).toBe(202);
    const done = await api.app.request("/v1/me/step-up/code", json({ code: sink.codeFor(email) }, bearer(token)));
    expect(done.status).toBe(204);
  }

  async function organizationOf(token: string, name = "Acme"): Promise<{ id: string; adminKey: string }> {
    const res = await api.app.request("/v1/me/organizations", json({ name }, bearer(token)));
    expect(res.status).toBe(201);
    const body = (await res.json()) as { organization: { id: string }; admin_key: { key: string } };
    api.issuedKeys.push(body.admin_key.key);
    return { id: body.organization.id, adminKey: body.admin_key.key };
  }

  async function invite(token: string, org: string, email: string, role: string): Promise<Response> {
    return api.app.request("/v1/members/invitations", json({ email, role }, as(token, org)));
  }

  /** The invitee signs in and accepts the one invitation to their address. */
  async function join(email: string, org: string): Promise<{ token: string; userId: string }> {
    const session = await signIn(email);
    const me = MeResponseSchema.parse(
      await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
    );
    const invitation = me.invitations.find((item) => item.organization.id === org);
    if (invitation === undefined) throw new Error(`No invitation to ${email} for ${org}.`);
    const accepted = await api.app.request(
      `/v1/me/invitations/${invitation.id}/accept`,
      json({}, bearer(session.token)),
    );
    expect(accepted.status).toBe(200);
    return session;
  }

  beforeAll(async () => {
    api = await makeTestApi({
      now: () => new Date(clock),
      signIn: { sink, codesPerDay: 500, codesPerClientPerDay: 1_000, codesPerAddressPerDay: 100 },
    });
  });

  afterAll(async () => {
    await api.close();
  });

  describe("inviting", () => {
    it("lets an Owner invite an address as Admin or Viewer, and lists it", async () => {
      const owner = await signIn("owner1@example.com");
      const org = await organizationOf(owner.token);
      const created = await invite(owner.token, org.id, "Ann@Example.com", "viewer");
      expect(created.status).toBe(201);
      const { invitation } = CreateInvitationResponseSchema.parse(await created.json());
      expect(invitation).toMatchObject({ email: "ann@example.com", role: "viewer", invited_by: owner.userId });
      expect(Date.parse(invitation.expires_at)).toBe(clock + AUTH_LIMITS.invitationTtlSeconds * 1_000);

      const listed = InvitationsResponseSchema.parse(
        await (await api.app.request("/v1/members/invitations", { headers: as(owner.token, org.id) })).json(),
      );
      expect(listed.invitations.map((item) => item.id)).toEqual([invitation.id]);
    });

    it("refuses the role owner and unknown fields", async () => {
      const owner = await signIn("owner2@example.com");
      const org = await organizationOf(owner.token);
      expect((await invite(owner.token, org.id, "x@example.com", "owner")).status).toBe(400);
      const extra = await api.app.request(
        "/v1/members/invitations",
        json({ email: "x@example.com", role: "viewer", note: "hi" }, as(owner.token, org.id)),
      );
      expect(extra.status).toBe(400);
    });

    it("refuses an address that is already a member", async () => {
      const owner = await signIn("owner3@example.com");
      const org = await organizationOf(owner.token);
      const body = await expectProblem(await invite(owner.token, org.id, "owner3@example.com", "admin"), 409);
      expect(body.reason).toBe("already-member");
    });

    it("replaces an earlier invitation to the same address", async () => {
      const owner = await signIn("owner4@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "twice@example.com", "viewer");
      const second = CreateInvitationResponseSchema.parse(
        await (await invite(owner.token, org.id, "twice@example.com", "admin")).json(),
      );
      const listed = InvitationsResponseSchema.parse(
        await (await api.app.request("/v1/members/invitations", { headers: as(owner.token, org.id) })).json(),
      );
      expect(listed.invitations).toHaveLength(1);
      expect(listed.invitations[0]).toMatchObject({ id: second.invitation.id, role: "admin" });
    });

    it("holds at most 50 pending invitations", async () => {
      const owner = await signIn("owner5@example.com");
      const org = await organizationOf(owner.token);
      for (let i = 0; i < AUTH_LIMITS.invitationsPerOrganization; i++) {
        expect((await invite(owner.token, org.id, `bulk${i}@example.com`, "viewer")).status).toBe(201);
      }
      const body = await expectProblem(await invite(owner.token, org.id, "one-more@example.com", "viewer"), 409);
      expect(body.reason).toBe("invitation-limit");
      // Replacing one is not a new one.
      expect((await invite(owner.token, org.id, "bulk0@example.com", "admin")).status).toBe(201);
    });

    it("is for an Owner: an admin key, an Admin and a Viewer are refused", async () => {
      const owner = await signIn("owner6@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "adm@example.com", "admin");
      await invite(owner.token, org.id, "view@example.com", "viewer");
      const admin = await join("adm@example.com", org.id);
      const viewer = await join("view@example.com", org.id);
      const byKey = await api.app.request(
        "/v1/members/invitations",
        json({ email: "k@example.com", role: "viewer" }, bearer(org.adminKey)),
      );
      await expectProblem(byKey, 403);
      await expectProblem(await invite(admin.token, org.id, "k@example.com", "viewer"), 403);
      await expectProblem(await invite(viewer.token, org.id, "k@example.com", "viewer"), 403);
    });

    it("can be revoked by an Owner, and then cannot be accepted", async () => {
      const owner = await signIn("owner7@example.com");
      const org = await organizationOf(owner.token);
      const { invitation } = CreateInvitationResponseSchema.parse(
        await (await invite(owner.token, org.id, "gone@example.com", "viewer")).json(),
      );
      const res = await api.app.request(`/v1/members/invitations/${invitation.id}`, {
        method: "DELETE",
        headers: as(owner.token, org.id),
      });
      expect(res.status).toBe(204);
      const session = await signIn("gone@example.com");
      const me = MeResponseSchema.parse(
        await (await api.app.request("/v1/me", { headers: bearer(session.token) })).json(),
      );
      expect(me.invitations).toEqual([]);
      await expectProblem(
        await api.app.request(`/v1/members/invitations/${invitation.id}`, {
          method: "DELETE",
          headers: as(owner.token, org.id),
        }),
        404,
      );
    });
  });

  describe("answering", () => {
    it("shows an invitation to the signed-in address only, and accepting makes a member with that role", async () => {
      const owner = await signIn("owner8@example.com");
      const org = await organizationOf(owner.token, "Beta");
      await invite(owner.token, org.id, "guest@example.com", "admin");
      const other = await signIn("other@example.com");
      expect(
        MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(other.token) })).json())
          .invitations,
      ).toEqual([]);

      const guest = await signIn("guest@example.com");
      const me = MeResponseSchema.parse(
        await (await api.app.request("/v1/me", { headers: bearer(guest.token) })).json(),
      );
      expect(me.invitations).toHaveLength(1);
      const [invitation] = me.invitations;
      expect(invitation).toMatchObject({ organization: { id: org.id, name: "Beta" }, role: "admin" });
      // Someone else's session cannot answer it: the same 404 as for an invitation that does not exist.
      const stolen = await api.app.request(
        `/v1/me/invitations/${invitation?.id}/accept`,
        json({}, bearer(other.token)),
      );
      await expectProblem(stolen, 404);
      // Later than the Owner's own membership, so that the order of the list is not a tie.
      clock += 1_000;
      const accepted = await api.app.request(
        `/v1/me/invitations/${invitation?.id}/accept`,
        json({}, bearer(guest.token)),
      );
      expect(AcceptInvitationResponseSchema.parse(await accepted.json()).organization).toEqual({
        id: org.id,
        name: "Beta",
        role: "admin",
      });
      const members = MembersResponseSchema.parse(
        await (await api.app.request("/v1/members", { headers: as(guest.token, org.id) })).json(),
      );
      expect(members.members.map((member) => [member.email, member.role])).toEqual([
        ["owner8@example.com", "owner"],
        ["guest@example.com", "admin"],
      ]);
      // Once.
      await expectProblem(
        await api.app.request(`/v1/me/invitations/${invitation?.id}/accept`, json({}, bearer(guest.token))),
        404,
      );
    });

    it("lets the invitee decline, and refuses an expired invitation", async () => {
      const owner = await signIn("owner9@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "no@example.com", "viewer");
      await invite(owner.token, org.id, "late@example.com", "viewer");
      const no = await signIn("no@example.com");
      const [first] = MeResponseSchema.parse(
        await (await api.app.request("/v1/me", { headers: bearer(no.token) })).json(),
      ).invitations;
      const declined = await api.app.request(`/v1/me/invitations/${first?.id}/decline`, json({}, bearer(no.token)));
      expect(declined.status).toBe(204);
      expect(
        MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(no.token) })).json())
          .organizations,
      ).toEqual([]);

      const late = await signIn("late@example.com");
      clock += AUTH_LIMITS.invitationTtlSeconds * 1_000 + 1_000;
      try {
        const lateSession = await signIn("late@example.com");
        expect(
          MeResponseSchema.parse(await (await api.app.request("/v1/me", { headers: bearer(lateSession.token) })).json())
            .invitations,
        ).toEqual([]);
      } finally {
        clock = T0;
      }
      expect(late.token).toBeDefined();
    });
  });

  describe("roles", () => {
    it("holds a Viewer to reads on every admin route, and lets an Admin change what an admin key can", async () => {
      const owner = await signIn("owner10@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "v@example.com", "viewer");
      await invite(owner.token, org.id, "a@example.com", "admin");
      const viewer = await join("v@example.com", org.id);
      const admin = await join("a@example.com", org.id);
      const create = (token: string) => api.app.request("/v1/apps", json({ name: "Shop" }, as(token, org.id)));
      await expectProblem(await create(viewer.token), 403);
      expect((await api.app.request("/v1/apps", { headers: as(viewer.token, org.id) })).status).toBe(200);
      expect((await api.app.request("/v1/members", { headers: as(viewer.token, org.id) })).status).toBe(200);
      const created = await create(admin.token);
      expect(created.status).toBe(201);
      api.issuedKeys.push(((await created.json()) as { shield_key: { key: string } }).shield_key.key);
    });

    it("lets an Owner change a role and remove a member, with effect at once", async () => {
      const owner = await signIn("owner11@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "m@example.com", "viewer");
      const member = await join("m@example.com", org.id);
      const patch = (role: string, token = owner.token) =>
        api.app.request(`/v1/members/${member.userId}`, {
          method: "PATCH",
          headers: { ...as(token, org.id), "Content-Type": "application/json" },
          body: JSON.stringify({ role }),
        });
      expect((await patch("admin")).status).toBe(200);
      const create = await api.app.request("/v1/apps", json({ name: "Shop" }, as(member.token, org.id)));
      expect(create.status).toBe(201);
      api.issuedKeys.push(((await create.json()) as { shield_key: { key: string } }).shield_key.key);
      // An Admin cannot change roles.
      await expectProblem(await patch("owner", member.token), 403);
      const removed = await api.app.request(`/v1/members/${member.userId}`, {
        method: "DELETE",
        headers: as(owner.token, org.id),
      });
      expect(removed.status).toBe(204);
      await expectProblem(await api.app.request("/v1/apps", { headers: as(member.token, org.id) }), 403);
      await expectProblem(await patch("viewer"), 404);
    });

    it("keeps an Owner: the last one cannot be demoted or removed, one of two can", async () => {
      const owner = await signIn("owner12@example.com");
      const org = await organizationOf(owner.token);
      const patch = (userId: string, role: string) =>
        api.app.request(`/v1/members/${userId}`, {
          method: "PATCH",
          headers: { ...as(owner.token, org.id), "Content-Type": "application/json" },
          body: JSON.stringify({ role }),
        });
      expect((await expectProblem(await patch(owner.userId, "admin"), 409)).reason).toBe("last-owner");
      const removeSelf = await api.app.request(`/v1/members/${owner.userId}`, {
        method: "DELETE",
        headers: as(owner.token, org.id),
      });
      expect((await expectProblem(removeSelf, 409)).reason).toBe("last-owner");
      await invite(owner.token, org.id, "second@example.com", "admin");
      const second = await join("second@example.com", org.id);
      expect((await patch(second.userId, "owner")).status).toBe(200);
      expect((await patch(owner.userId, "viewer")).status).toBe(200);
    });

    it("keeps one Organization's members out of another's", async () => {
      const ownerA = await signIn("owner13@example.com");
      const orgA = await organizationOf(ownerA.token, "A");
      const ownerB = await signIn("owner14@example.com");
      const orgB = await organizationOf(ownerB.token, "B");
      await expectProblem(
        await api.app.request(`/v1/members/${ownerB.userId}`, {
          method: "DELETE",
          headers: as(ownerA.token, orgA.id),
        }),
        404,
      );
      await expectProblem(await invite(ownerA.token, orgB.id, "x@example.com", "viewer"), 403);
    });
  });

  describe("audit", () => {
    it("names the user and ids, never an address", async () => {
      const owner = await signIn("owner15@example.com");
      const org = await organizationOf(owner.token);
      await invite(owner.token, org.id, "audited@example.com", "viewer");
      const joined = await join("audited@example.com", org.id);
      await api.app.request(`/v1/members/${joined.userId}`, {
        method: "PATCH",
        headers: { ...as(owner.token, org.id), "Content-Type": "application/json" },
        body: JSON.stringify({ role: "admin" }),
      });
      await api.app.request(`/v1/members/${joined.userId}`, { method: "DELETE", headers: as(owner.token, org.id) });
      const audit = ListAuditResponseSchema.parse(
        await (await api.app.request("/v1/audit?limit=100", { headers: as(owner.token, org.id) })).json(),
      );
      const actions = audit.entries.map((entry) => entry.action);
      for (const action of ["member.invite", "member.join", "member.role_change", "member.remove"] as const) {
        expect(actions).toContain(action);
      }
      const entries = audit.entries.filter((entry) => entry.action.startsWith("member."));
      for (const entry of entries) {
        expect(entry.actor).toMatchObject({ kind: "user" });
        expect(entry.summary).not.toMatch(/@/);
      }
      expect(JSON.stringify(audit)).not.toContain("audited@example.com");
    });
  });
});
