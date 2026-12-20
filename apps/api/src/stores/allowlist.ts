import { type AllowlistEntry, CONTAINMENT_LIMITS } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

interface EntryRow {
  id: string;
  cidr: string;
  note: string;
  created_at: Date;
  created_by: string;
  app_id: string | null;
}

const COLUMNS = "id, cidr, note, created_at, created_by, app_id";

function toEntry(row: EntryRow): AllowlistEntry {
  return {
    id: row.id,
    cidr: row.cidr,
    note: row.note,
    created_at: row.created_at.toISOString(),
    created_by: row.created_by,
    app_id: row.app_id,
  };
}

/**
 * The allowlist of the transaction's Organization, oldest first (by `created_at`, then id): at most
 * `CONTAINMENT_LIMITS.allowlistMax` entries, which is all of them.
 */
export async function listAllowlist(q: Queryable, appIds?: readonly string[]): Promise<AllowlistEntry[]> {
  // Slice 26f1: `appIds` (a Member's grants) keeps only the entries tagged to those Apps; none: all of them.
  const { rows } = await q.query<EntryRow>(
    `SELECT ${COLUMNS} FROM allowlist_entries WHERE ($2::text[] IS NULL OR app_id = ANY($2::text[]))
     ORDER BY created_at, id LIMIT $1`,
    [CONTAINMENT_LIMITS.allowlistMax, appIds ?? null],
  );
  return rows.map(toEntry);
}

export async function countAllowlist(q: Queryable): Promise<number> {
  const { rows } = await q.query<{ n: number }>("SELECT count(*)::int AS n FROM allowlist_entries");
  return rows[0]?.n ?? 0;
}

/** Whether the allowlist holds exactly this (canonical) CIDR in this scope: one App's, or the Organization's (null). */
export async function allowlistHas(q: Queryable, cidr: string, appId: string | null = null): Promise<boolean> {
  const { rows } = await q.query("SELECT 1 FROM allowlist_entries WHERE cidr = $1 AND app_id IS NOT DISTINCT FROM $2", [
    cidr,
    appId,
  ]);
  return rows.length > 0;
}

/**
 * Stores an entry. `cidr` must be canonical. A CIDR already on the Organization's allowlist raises a unique
 * violation (SQL state 23505); the caller checks first and turns a concurrent duplicate into a 409.
 */
export async function insertAllowlistEntry(
  q: Queryable,
  input: {
    organizationId: string;
    id: string;
    cidr: string;
    note: string;
    createdAt: Date;
    createdBy: string;
    appId?: string | null;
  },
): Promise<AllowlistEntry> {
  const { rows } = await q.query<EntryRow>(
    `INSERT INTO allowlist_entries (organization_id, id, cidr, note, created_at, created_by, app_id)
     VALUES ($1, $2, $3, $4, $5::timestamptz, $6, $7)
     RETURNING ${COLUMNS}`,
    [
      input.organizationId,
      input.id,
      input.cidr,
      input.note,
      input.createdAt.toISOString(),
      input.createdBy,
      input.appId ?? null,
    ],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("The allowlist entry was not stored.");
  return toEntry(row);
}

/** One entry of the transaction's Organization, or null. */
export async function findAllowlistEntry(q: Queryable, id: string): Promise<AllowlistEntry | null> {
  const { rows } = await q.query<EntryRow>(`SELECT ${COLUMNS} FROM allowlist_entries WHERE id = $1`, [id]);
  return rows[0] === undefined ? null : toEntry(rows[0]);
}

/** Removes an entry of the transaction's Organization: its CIDR, or null when there is none with this id. */
export async function deleteAllowlistEntry(q: Queryable, id: string): Promise<string | null> {
  const { rows } = await q.query<{ cidr: string }>("DELETE FROM allowlist_entries WHERE id = $1 RETURNING cidr", [id]);
  return rows[0]?.cidr ?? null;
}

/**
 * The CIDRs that apply to one App, as its Policy Bundle carries them: the Organization-wide entries and the App's own,
 * in `listAllowlist` order (slice 26f1).
 */
export async function allowlistCidrs(q: Queryable, appId: string): Promise<string[]> {
  return (await listAllowlist(q))
    .filter((entry) => entry.app_id === null || entry.app_id === appId)
    .map((entry) => entry.cidr);
}
