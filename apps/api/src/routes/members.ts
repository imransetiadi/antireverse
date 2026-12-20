import {
  type AppGrantResponse,
  type AppGrantsResponse,
  AUTH_LIMITS,
  ChangeRoleRequestSchema,
  CreateInvitationRequestSchema,
  type CreateInvitationResponse,
  ID_PATTERNS,
  type InvitationsResponse,
  type MemberRole,
  type ResetPasskeysResponse,
  SetAppGrantRequestSchema,
} from "@antireverse/protocol";
import { Hono } from "hono";
import { audit, requestIdOf } from "../audit.ts";
import { type AppEnv, requireKey, requireOwner, requireStepUp } from "../auth/authenticate.ts";
import { resetPasskeys } from "../auth/passkeys.ts";
import {
  createInvitation,
  deleteInvitation,
  deleteMembership,
  type InvitationRow,
  organizationMembers,
  pendingInvitations,
  setMemberRole,
} from "../auth/sessions.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { clearGrants, deleteGrant, listGrants, setGrant } from "../stores/app-grants.ts";
import { findApp, listApps } from "../stores/apps.ts";
import { validateJson } from "../validate.ts";

// Slice 24c1: who is in an Organization and as what. Any admin principal reads; only an Owner (a signed-in member, not
// a key) invites, revokes, changes roles and removes. An Organization keeps at least one Owner. Every change is audited
// by the user and names ids and roles, never an address.

const wire = (row: InvitationRow): InvitationsResponse["invitations"][number] => ({
  id: row.id,
  email: row.email,
  role: row.role,
  grants: row.grants,
  invited_by: row.invitedBy,
  created_at: row.createdAt.toISOString(),
  expires_at: row.expiresAt.toISOString(),
});

const ROLE_WORDS: Record<MemberRole, string> = { owner: "Owner", admin: "Admin", viewer: "Viewer", member: "Member" };

export function memberRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  const stepUp = requireStepUp(db);

  routes.get("/v1/members/invitations", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const rows = await db.tx({ organizationId }, (q) => pendingInvitations(q, now()));
    return c.json({ invitations: rows.map(wire) } satisfies InvitationsResponse);
  });

  routes.post(
    "/v1/members/invitations",
    admin,
    requireOwner,
    stepUp,
    limitBody(),
    validateJson(CreateInvitationRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const { email, role, grants } = c.req.valid("json");
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        if ((await organizationMembers(q)).some((member) => member.email === email)) return "already-member" as const;
        // Slice 26d: every App an invitation names is one of this Organization's (another's is invisible to the transaction).
        const known = new Set((await listApps(q)).map((app) => app.id));
        if (grants.some((grant) => !known.has(grant.app_id))) return "unknown-app" as const;

        const made = await createInvitation(q, {
          organizationId,
          email,
          role,
          grants,
          invitedBy: actorId,
          at,
          limit: AUTH_LIMITS.invitationsPerOrganization,
        });
        if (made === "limit") return made;
        await audit(
          q,
          { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
          {
            action: "member.invite",
            target: { kind: "invitation", id: made.id },
            summary: `The user ${actorId} invited a person as ${ROLE_WORDS[role]}${grants.length === 0 ? "" : ` with access to ${grants.length} App(s)`} (${made.id}).`,
            at,
          },
        );
        return made;
      });
      if (outcome === "unknown-app") return problem(c, "not-found");
      if (outcome === "already-member") return problem(c, "conflict", undefined, "already-member");
      if (outcome === "limit") return problem(c, "conflict", undefined, "invitation-limit");
      return c.json({ invitation: wire(outcome) } satisfies CreateInvitationResponse, 201);
    },
  );

  routes.delete("/v1/members/invitations/:id", admin, requireOwner, stepUp, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const id = c.req.param("id");
    if (!ID_PATTERNS.inv.test(id)) return problem(c, "not-found");
    const at = now();
    const removed = await db.tx({ organizationId }, async (q) => {
      if (!(await deleteInvitation(q, id))) return false;
      await audit(
        q,
        { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "member.invitation_revoke",
          target: { kind: "invitation", id },
          summary: `The user ${actorId} revoked the invitation ${id}.`,
          at,
        },
      );
      return true;
    });
    return removed ? c.body(null, 204) : problem(c, "not-found");
  });

  routes.patch(
    "/v1/members/:userId",
    admin,
    requireOwner,
    stepUp,
    limitBody(),
    validateJson(ChangeRoleRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const userId = c.req.param("userId");
      if (!ID_PATTERNS.usr.test(userId)) return problem(c, "not-found");
      const { role } = c.req.valid("json");
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        const members = await organizationMembers(q);
        const target = members.find((member) => member.user_id === userId);
        if (target === undefined) return "not-found" as const;
        if (target.role === role) return target;
        if (target.role === "owner" && members.filter((member) => member.role === "owner").length === 1) {
          return "last-owner" as const;
        }
        await setMemberRole(q, userId, role);
        // Slice 26a: grants belong to a Member and start from nothing: whoever has a role in the whole Organization needs
        // none, and one made in a race with this change never survives to be there when the role becomes `member`.
        await clearGrants(q, userId);
        await audit(
          q,
          { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
          {
            action: "member.role_change",
            target: { kind: "member", id: userId },
            summary: `The user ${actorId} changed the role of ${userId} from ${ROLE_WORDS[target.role]} to ${ROLE_WORDS[role]}.`,
            at,
          },
        );
        return { ...target, role };
      });
      if (outcome === "not-found") return problem(c, "not-found");
      if (outcome === "last-owner") return problem(c, "conflict", undefined, "last-owner");
      return c.json({ member: outcome });
    },
  );

  routes.delete("/v1/members/:userId", admin, requireOwner, stepUp, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const userId = c.req.param("userId");
    if (!ID_PATTERNS.usr.test(userId)) return problem(c, "not-found");
    const at = now();
    const outcome = await db.tx({ organizationId }, async (q) => {
      const members = await organizationMembers(q);
      const target = members.find((member) => member.user_id === userId);
      if (target === undefined) return "not-found" as const;
      if (target.role === "owner" && members.filter((member) => member.role === "owner").length === 1) {
        return "last-owner" as const;
      }
      await deleteMembership(q, userId);
      await audit(
        q,
        { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "member.remove",
          target: { kind: "member", id: userId },
          summary: `The user ${actorId} removed the member ${userId} (${ROLE_WORDS[target.role]}).`,
          at,
        },
      );
      return "removed" as const;
    });
    if (outcome === "not-found") return problem(c, "not-found");
    if (outcome === "last-owner") return problem(c, "conflict", undefined, "last-owner");
    return c.body(null, 204);
  });

  // Slice 26a: roles per App. An Owner, after a step-up, grants a Member (a member with no Organization-wide role) one
  // App at a time, as admin or viewer. Another role in the Organization needs no grant, so it is refused (409).
  routes.get("/v1/members/:userId/apps", admin, requireOwner, async (c) => {
    const { organizationId } = c.var.principal;
    const userId = c.req.param("userId");
    if (!ID_PATTERNS.usr.test(userId)) return problem(c, "not-found");
    const grants = await db.tx({ organizationId }, async (q) => {
      const target = (await organizationMembers(q)).find((member) => member.user_id === userId);
      return target === undefined ? null : listGrants(q, userId);
    });
    if (grants === null) return problem(c, "not-found");
    return c.json({ grants } satisfies AppGrantsResponse);
  });

  routes.put(
    "/v1/members/:userId/apps/:appId",
    admin,
    requireOwner,
    stepUp,
    limitBody(),
    validateJson(SetAppGrantRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const userId = c.req.param("userId");
      const appId = c.req.param("appId");
      if (!ID_PATTERNS.usr.test(userId) || !ID_PATTERNS.app.test(appId)) return problem(c, "not-found");
      const { role } = c.req.valid("json");
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        const target = (await organizationMembers(q)).find((member) => member.user_id === userId);
        if (target === undefined || (await findApp(q, appId)) === null) return "not-found" as const;
        if (target.role !== "member") return "has-access" as const;
        const grant = await setGrant(q, { organizationId, userId, appId, role, grantedBy: actorId, at });
        if (grant === null) return "has-access" as const;
        await audit(
          q,
          { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
          {
            action: "member.app_access.set",
            appId,
            target: { kind: "member", id: userId },
            summary: `The user ${actorId} gave the member ${userId} the role ${role} on the App ${appId}.`,
            at,
          },
        );
        return grant;
      });
      if (outcome === "not-found") return problem(c, "not-found");
      if (outcome === "has-access") return problem(c, "conflict", undefined, "member-has-organization-access");
      return c.json({ grant: outcome } satisfies AppGrantResponse);
    },
  );

  routes.delete("/v1/members/:userId/apps/:appId", admin, requireOwner, stepUp, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const userId = c.req.param("userId");
    const appId = c.req.param("appId");
    if (!ID_PATTERNS.usr.test(userId) || !ID_PATTERNS.app.test(appId)) return problem(c, "not-found");
    const at = now();
    const removed = await db.tx({ organizationId }, async (q) => {
      if (!(await deleteGrant(q, userId, appId))) return false;
      await audit(
        q,
        { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "member.app_access.remove",
          appId,
          target: { kind: "member", id: userId },
          summary: `The user ${actorId} removed the access of the member ${userId} to the App ${appId}.`,
          at,
        },
      );
      return true;
    });
    return removed ? c.body(null, 204) : problem(c, "not-found");
  });

  // Slice 24k: a member lost their device. An Owner removes the member's passkeys and ends their sessions; the member
  // signs in again with an email code and adds a new passkey. Never on oneself (the Security page does that).
  routes.post("/v1/members/:userId/passkeys/reset", admin, requireOwner, stepUp, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const userId = c.req.param("userId");
    if (!ID_PATTERNS.usr.test(userId)) return problem(c, "not-found");
    if (userId === actorId) return problem(c, "conflict", undefined, "member-is-self");
    const at = now();
    const reset = await resetPasskeys(db, organizationId, userId, at);
    if (reset.outcome !== "reset") {
      if (reset.outcome === "not-member") return problem(c, "not-found");
      return problem(c, "conflict", undefined, "member-in-other-organization");
    }
    const { passkeysRemoved, sessionsEnded } = reset;
    await db.tx({ organizationId }, (q) =>
      audit(
        q,
        { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "passkey.reset",
          target: { kind: "member", id: userId },
          summary: `The user ${actorId} reset the passkeys of the member ${userId}: ${passkeysRemoved} removed, ${sessionsEnded} session(s) ended.`,
          at,
        },
      ),
    );
    return c.json({ passkeys_removed: passkeysRemoved, sessions_ended: sessionsEnded } satisfies ResetPasskeysResponse);
  });

  return routes;
}
