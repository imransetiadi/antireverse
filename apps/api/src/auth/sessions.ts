import { createHash } from "node:crypto";
import { AUTH_LIMITS, type MemberRole, type Membership, type MembersResponse } from "@antireverse/protocol";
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
