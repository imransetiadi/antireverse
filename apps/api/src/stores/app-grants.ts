import type { AppGrant, AppRole } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

// Slice 26a: a member's role on one App. Every read and write is a tenant transaction of the Organization.

interface GrantRow {
  app_id: string;
  role: AppRole;
  created_at: Date;
}

const toGrant = (row: GrantRow): AppGrant => ({
  app_id: row.app_id,
  role: row.role,
  created_at: row.created_at.toISOString(),
});

/** The member's grants, oldest first. */
export async function listGrants(q: Queryable, userId: string): Promise<AppGrant[]> {
  const { rows } = await q.query<GrantRow>(
    "SELECT app_id, role, created_at FROM app_grants WHERE user_id = $1 ORDER BY created_at, app_id",
    [userId],
  );
  return rows.map(toGrant);
}

/**
 * Slice 26g: an admin key made for one App holds one `admin` grant on it, by its own row. `userId` below is then the
 * key's id (`key_…`, what `actorId` is for a key). Slice 26j: a revoked key holds nothing. The gate refuses it; the
 * queries below answer a request that was past the gate when the key was revoked and asks again before it writes.
 */
const isKeyId = (id: string): boolean => id.startsWith("key_");

/** The member's role on one App, or null when there is no grant. */
export async function grantRole(q: Queryable, userId: string, appId: string): Promise<AppRole | null> {
  if (isKeyId(userId)) {
    const { rows } = await q.query(
      "SELECT 1 FROM api_keys WHERE id = $1 AND kind = 'admin' AND app_id = $2 AND revoked_at IS NULL",
      [userId, appId],
    );
    return rows.length > 0 ? "admin" : null;
  }
  const { rows } = await q.query<{ role: AppRole }>("SELECT role FROM app_grants WHERE user_id = $1 AND app_id = $2", [
    userId,
    appId,
  ]);
  return rows[0]?.role ?? null;
}

/**
 * Makes or replaces the grant, only while the member's role is `member` (one statement: a role change that commits
 * meanwhile cannot leave a grant on someone who has a role in the whole Organization). False when it was not made.
 * The caller has checked that the App is this Organization's.
 */
export async function setGrant(
  q: Queryable,
  input: { organizationId: string; userId: string; appId: string; role: AppRole; grantedBy: string; at: Date },
): Promise<AppGrant | null> {
  const { rows } = await q.query<GrantRow>(
    `INSERT INTO app_grants (organization_id, user_id, app_id, role, granted_by, created_at)
     SELECT m.organization_id, m.user_id, $3, $4, $5, $6
     FROM memberships m
     WHERE m.organization_id = $1 AND m.user_id = $2 AND m.role = 'member'
     ON CONFLICT (organization_id, user_id, app_id)
     DO UPDATE SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by
     RETURNING app_id, role, created_at`,
    [input.organizationId, input.userId, input.appId, input.role, input.grantedBy, input.at],
  );
  const row = rows[0];
  return row === undefined ? null : toGrant(row);
}

/** Whether the member holds an `admin` grant on any App of the transaction's Organization. */
export async function hasAdminGrant(q: Queryable, userId: string): Promise<boolean> {
  if (isKeyId(userId)) {
    const { rows } = await q.query(
      "SELECT 1 FROM api_keys WHERE id = $1 AND kind = 'admin' AND app_id IS NOT NULL AND revoked_at IS NULL",
      [userId],
    );
    return rows.length > 0;
  }
  const { rows } = await q.query("SELECT 1 FROM app_grants WHERE user_id = $1 AND role = 'admin' LIMIT 1", [userId]);
  return rows.length > 0;
}

/** Removes one grant; false when there was none. */
export async function deleteGrant(q: Queryable, userId: string, appId: string): Promise<boolean> {
  const { rows } = await q.query("DELETE FROM app_grants WHERE user_id = $1 AND app_id = $2 RETURNING 1", [
    userId,
    appId,
  ]);
  return rows.length > 0;
}

/** Removes every grant of the member (their role is no longer `member`). */
export async function clearGrants(q: Queryable, userId: string): Promise<void> {
  await q.query("DELETE FROM app_grants WHERE user_id = $1", [userId]);
}

/** The ids of the Apps a member holds a grant on, in any role (slice 26c: the scope of the App-keyed read routes). */
export async function grantedAppIds(q: Queryable, userId: string): Promise<string[]> {
  if (isKeyId(userId)) {
    const { rows } = await q.query<{ app_id: string }>(
      "SELECT app_id FROM api_keys WHERE id = $1 AND kind = 'admin' AND app_id IS NOT NULL AND revoked_at IS NULL",
      [userId],
    );
    return rows.map((row) => row.app_id);
  }
  const { rows } = await q.query<{ app_id: string }>("SELECT app_id FROM app_grants WHERE user_id = $1", [userId]);
  return rows.map((row) => row.app_id);
}
