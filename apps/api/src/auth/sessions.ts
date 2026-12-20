import { createHash } from "node:crypto";
import {
  AUTH_LIMITS,
  type InvitationGrant,
  type MemberRole,
  type Membership,
  type MembersResponse,
} from "@antireverse/protocol";
import { generateSessionToken, hashKey, newId } from "@antireverse/protocol/server";
import type { Db, Queryable } from "../db/db.ts";

// Slice 24a: the identity tables of migration 0050, through their definer functions. `users`, `email_codes` and
// `sessions` belong to no tenant and the request role has no grant on them; `memberships` is a tenant table. Codes and
// tokens are stored as SHA-256 hashes only, never in clear; a code's hash binds its address.

/** The hash a code is stored and looked up by: SHA-256 of the address and the code, so that a code is one address's. */
export function codeHash(email: string, code: string): string {
  return createHash("sha256").update(`${email}/${code}`, "utf8").digest("hex");
}

/** Issued, or which cap refused the code (migration 0051 checks them in this order). */
export type IssueOutcome = "issued" | "address-limit" | "address-daily-limit" | "client-limit" | "daily-limit";

/** Records a new code for the address if the caps allow it (it supersedes the address's earlier unused codes). */
export async function issueCode(
  db: Db,
  input: {
    email: string;
    code: string;
    at: Date;
    /** The client network the code is asked from (`addressPrefix`), or "unknown". */
    client: string;
    codesPerDay: number;
    codesPerAddressPerDay: number;
    codesPerClientPerDay: number;
  },
): Promise<IssueOutcome> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ outcome: IssueOutcome }>(
      "SELECT auth_code_issue($1, $2, $3, $4, $5, $6, $7, $8, $9) AS outcome",
      [
        input.email,
        codeHash(input.email, input.code),
        input.at,
        AUTH_LIMITS.codeTtlSeconds,
        AUTH_LIMITS.codesPerAddressPerHour,
        input.codesPerDay,
        input.client,
        input.codesPerAddressPerDay,
        input.codesPerClientPerDay,
      ],
    );
    const outcome = rows[0]?.outcome;
    if (outcome === undefined) throw new Error("auth_code_issue answered nothing.");
    return outcome;
  });
}

export interface SignedIn {
  userId: string;
  email: string;
  /** True when this sign-in created the user. */
  created: boolean;
}

/**
 * Spends the address's live code if `code` is it, creating the user on its first sign-in. Null for every failure: no
 * code, expired, used, superseded, wrong (which counts against the code's attempts) or spent.
 */
export async function consumeCode(db: Db, input: { email: string; code: string; at: Date }): Promise<SignedIn | null> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ user_id: string; email: string; created: boolean }>(
      "SELECT * FROM auth_code_consume($1, $2, $3, $4, $5)",
      [input.email, codeHash(input.email, input.code), input.at, AUTH_LIMITS.codeAttempts, newId("usr")],
    );
    const row = rows[0];
    return row === undefined ? null : { userId: row.user_id, email: row.email, created: row.created };
  });
}

/** Opens a session for the user. The token leaves here once: only its hash is stored. */
export async function createSession(
  db: Db,
  userId: string,
  at: Date,
): Promise<{ token: string; sessionId: string; expiresAt: Date }> {
  const token = generateSessionToken();
  const sessionId = newId("ses");
  const expiresAt = await db.tx("none", async (q) => {
    const { rows } = await q.query<{ expires_at: Date }>(
      "SELECT auth_session_create($1, $2, $3, $4, $5) AS expires_at",
      [sessionId, userId, hashKey(token), at, AUTH_LIMITS.sessionAbsoluteSeconds],
    );
    const value = rows[0]?.expires_at;
    if (value === undefined) throw new Error("auth_session_create answered nothing.");
    return value;
  });
  return { token, sessionId, expiresAt };
}

/** The user of a live session. */
export interface SessionUser {
  sessionId: string;
  userId: string;
  email: string;
}

/**
 * The live session with this token hash (not revoked, not idle 12 hours, not past its 7 days), or null. A request
 * counts as use (`touch`, the default); a live stream's re-check does not, so an open tab cannot keep a session alive.
 */
export async function findSession(db: Db, tokenHash: string, at: Date, touch = true): Promise<SessionUser | null> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ session_id: string; user_id: string; email: string }>(
      "SELECT * FROM auth_session_lookup($1, $2, $3, $4)",
      [tokenHash, at, AUTH_LIMITS.sessionIdleSeconds, touch],
    );
    const row = rows[0];
    return row === undefined ? null : { sessionId: row.session_id, userId: row.user_id, email: row.email };
  });
}

/** Ends the session with this token hash. True when a live one ended. */
export async function revokeSession(db: Db, tokenHash: string, at: Date): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ revoked: boolean }>("SELECT auth_session_revoke($1, $2) AS revoked", [
      tokenHash,
      at,
    ]);
    return rows[0]?.revoked === true;
  });
}

/** The user's id, address and creation time, or null. */
export async function findUser(db: Db, userId: string): Promise<{ id: string; email: string; createdAt: Date } | null> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ id: string; email: string; created_at: Date }>("SELECT * FROM auth_user($1)", [
      userId,
    ]);
    const row = rows[0];
    return row === undefined ? null : { id: row.id, email: row.email, createdAt: row.created_at };
  });
}

/** Every Organization the user is a member of, oldest membership first. */
export async function userMemberships(db: Db, userId: string): Promise<Membership[]> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ organization_id: string; name: string; role: MemberRole }>(
      "SELECT * FROM auth_user_memberships($1)",
      [userId],
    );
    return rows.map((row) => ({ id: row.organization_id, name: row.name, role: row.role }));
  });
}

/** Whether the user is a member of the Organization. Tenant transaction of that Organization. */
export async function isMember(q: Queryable, organizationId: string, userId: string): Promise<boolean> {
  const { rows } = await q.query("SELECT 1 FROM memberships WHERE organization_id = $1 AND user_id = $2", [
    organizationId,
    userId,
  ]);
  return rows.length > 0;
}

/** The transaction's Organization's members, oldest first. Tenant transaction. */
export async function organizationMembers(q: Queryable): Promise<MembersResponse["members"]> {
  const { rows } = await q.query<{ user_id: string; email: string; role: MemberRole; created_at: Date }>(
    "SELECT * FROM auth_organization_members()",
  );
  return rows.map((row) => ({
    user_id: row.user_id,
    email: row.email,
    role: row.role,
    created_at: row.created_at.toISOString(),
  }));
}

/** Adds the user to the transaction's Organization. Tenant transaction. */
export async function insertMembership(
  q: Queryable,
  input: { organizationId: string; userId: string; role: MemberRole; at: Date },
): Promise<void> {
  await q.query("INSERT INTO memberships (organization_id, user_id, role, created_at) VALUES ($1, $2, $3, $4)", [
    input.organizationId,
    input.userId,
    input.role,
    input.at,
  ]);
}

// --- Slice 24c1: roles and invitations -----------------------------------------------------------------------------

/** One member's role in the transaction's Organization, or null when the user is not a member. Tenant transaction. */
export async function memberRole(q: Queryable, organizationId: string, userId: string): Promise<MemberRole | null> {
  const { rows } = await q.query<{ role: MemberRole }>(
    "SELECT role FROM memberships WHERE organization_id = $1 AND user_id = $2",
    [organizationId, userId],
  );
  return rows[0]?.role ?? null;
}

/** Changes a member's role. Tenant transaction. */
export async function setMemberRole(q: Queryable, userId: string, role: MemberRole): Promise<void> {
  await q.query("UPDATE memberships SET role = $2 WHERE user_id = $1", [userId, role]);
}

/** Removes a member. Tenant transaction. */
export async function deleteMembership(q: Queryable, userId: string): Promise<void> {
  await q.query("DELETE FROM memberships WHERE user_id = $1", [userId]);
}

/** A pending invitation as its Organization sees it. */
export interface InvitationRow {
  id: string;
  email: string;
  role: "admin" | "viewer" | "member";
  /** The App grants a `member` gets on joining (slice 26d). */
  grants: InvitationGrant[];
  invitedBy: string;
  createdAt: Date;
  expiresAt: Date;
}

interface RawInvitation {
  id: string;
  email: string;
  role: "admin" | "viewer" | "member";
  grants: InvitationGrant[];
  invited_by: string;
  created_at: Date;
  expires_at: Date;
}

const toInvitation = (row: RawInvitation): InvitationRow => ({
  id: row.id,
  email: row.email,
  role: row.role,
  grants: row.grants,
  invitedBy: row.invited_by,
  createdAt: row.created_at,
  expiresAt: row.expires_at,
});

/** The Organization's unexpired invitations, oldest first. Tenant transaction. */
export async function pendingInvitations(q: Queryable, at: Date): Promise<InvitationRow[]> {
  const { rows } = await q.query<RawInvitation>(
    "SELECT id, email, role, grants, invited_by, created_at, expires_at FROM invitations WHERE expires_at > $1 ORDER BY created_at, id",
    [at],
  );
  return rows.map(toInvitation);
}

/**
 * Invites an address: an earlier invitation to it is replaced, expired ones are removed. `limit` refuses the invitation
 * of a new address when that many are pending. Tenant transaction.
 */
export async function createInvitation(
  q: Queryable,
  input: {
    organizationId: string;
    email: string;
    role: "admin" | "viewer" | "member";
    grants: readonly InvitationGrant[];
    invitedBy: string;
    at: Date;
    limit: number;
  },
): Promise<InvitationRow | "limit"> {
  await q.query("DELETE FROM invitations WHERE expires_at <= $1 OR email = $2", [input.at, input.email]);
  const { rows: counted } = await q.query<{ n: string }>("SELECT count(*) AS n FROM invitations");
  if (Number(counted[0]?.n ?? 0) >= input.limit) return "limit";
  const id = newId("inv");
  const expiresAt = new Date(input.at.getTime() + AUTH_LIMITS.invitationTtlSeconds * 1_000);
  await q.query(
    "INSERT INTO invitations (id, organization_id, email, role, grants, invited_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)",
    [
      id,
      input.organizationId,
      input.email,
      input.role,
      JSON.stringify(input.grants),
      input.invitedBy,
      input.at,
      expiresAt,
    ],
  );
  return {
    id,
    email: input.email,
    role: input.role,
    grants: [...input.grants],
    invitedBy: input.invitedBy,
    createdAt: input.at,
    expiresAt,
  };
}

/** Removes an invitation; true when there was one. Tenant transaction. */
export async function deleteInvitation(q: Queryable, id: string): Promise<boolean> {
  const { rows } = await q.query("DELETE FROM invitations WHERE id = $1 RETURNING id", [id]);
  return rows.length > 0;
}

/** An invitation to the user's own address, with its Organization's name. */
export interface MyInvitationRow {
  id: string;
  organizationId: string;
  organizationName: string;
  role: "admin" | "viewer";
  createdAt: Date;
  expiresAt: Date;
}

/** The unexpired invitations to the address of this user, across Organizations. */
export async function userInvitations(db: Db, userId: string, at: Date): Promise<MyInvitationRow[]> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{
      id: string;
      organization_id: string;
      name: string;
      role: "admin" | "viewer";
      created_at: Date;
      expires_at: Date;
    }>("SELECT * FROM auth_user_invitations($1, $2)", [userId, at]);
    return rows.map((row) => ({
      id: row.id,
      organizationId: row.organization_id,
      organizationName: row.name,
      role: row.role,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    }));
  });
}

/**
 * Answers an invitation of the transaction's Organization as this user: the invitation is removed and, on acceptance,
 * the membership is made. The role when it was the user's and (on acceptance) made a membership; null otherwise.
 * Tenant transaction.
 */
export async function respondToInvitation(
  q: Queryable,
  input: { id: string; userId: string; accept: boolean; at: Date },
): Promise<"admin" | "viewer" | "member" | null> {
  const { rows } = await q.query<{ role: "admin" | "viewer" | "member" }>(
    "SELECT * FROM auth_invitation_respond($1, $2, $3, $4)",
    [input.id, input.userId, input.accept, input.at],
  );
  return rows[0]?.role ?? null;
}

// --- Slice 24b: step-up --------------------------------------------------------------------------------------------

/** How a step-up was made (migration 0056). */
export type StepUpMethod = "code" | "passkey";

/** Marks the session as stepped up at `at`, by `method`. */
export async function markSteppedUp(db: Db, sessionId: string, at: Date, method: StepUpMethod): Promise<void> {
  await db.tx("none", (q) => q.query("SELECT auth_session_step_up_by($1, $2, $3)", [sessionId, at, method]));
}

/** True while the live session stepped up within the last `windowSeconds`, by `method` when one is given. */
export async function sessionSteppedUp(
  db: Db,
  sessionId: string,
  at: Date,
  windowSeconds: number,
  method?: StepUpMethod,
): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ ok: boolean }>("SELECT auth_session_stepped_up_by($1, $2, $3, $4) AS ok", [
      sessionId,
      at,
      windowSeconds,
      method ?? null,
    ]);
    return rows[0]?.ok === true;
  });
}

/** A live session of a user, as the list shows it. */
export interface SessionRow {
  id: string;
  createdAt: Date;
  lastUsedAt: Date;
  expiresAt: Date;
}

/** The user's live sessions, most recently used first (slice 24d). */
export async function listSessions(db: Db, userId: string, at: Date): Promise<SessionRow[]> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ id: string; created_at: Date; last_used_at: Date; expires_at: Date }>(
      "SELECT * FROM auth_session_list($1, $2, $3)",
      [userId, at, AUTH_LIMITS.sessionIdleSeconds],
    );
    return rows.map((row) => ({
      id: row.id,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
    }));
  });
}

/** Ends one live session of the user. True when it was theirs and live. */
export async function endSession(db: Db, userId: string, sessionId: string, at: Date): Promise<boolean> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ ended: boolean }>("SELECT auth_session_end($1, $2, $3) AS ended", [
      userId,
      sessionId,
      at,
    ]);
    return rows[0]?.ended === true;
  });
}

/** Ends every live session of the user but `keepSessionId`. How many ended. */
export async function endOtherSessions(db: Db, userId: string, keepSessionId: string, at: Date): Promise<number> {
  return db.tx("none", async (q) => {
    const { rows } = await q.query<{ ended: number }>("SELECT auth_session_end_others($1, $2, $3) AS ended", [
      userId,
      keepSessionId,
      at,
    ]);
    return rows[0]?.ended ?? 0;
  });
}

/**
 * Gives the live session a new token, only while it still holds `oldToken`; the old one stops working at once. The new
 * token leaves here once. Null when nothing was rotated (ended meanwhile, or another rotation won).
 */
export async function rotateSession(
  db: Db,
  userId: string,
  sessionId: string,
  oldToken: string,
  at: Date,
): Promise<{ token: string; expiresAt: Date } | null> {
  const token = generateSessionToken();
  const expiresAt = await db.tx("none", async (q) => {
    const { rows } = await q.query<{ expires_at: Date | null }>(
      "SELECT auth_session_rotate($1, $2, $3, $4, $5) AS expires_at",
      [userId, sessionId, hashKey(oldToken), hashKey(token), at],
    );
    return rows[0]?.expires_at ?? null;
  });
  return expiresAt === null ? null : { token, expiresAt };
}
