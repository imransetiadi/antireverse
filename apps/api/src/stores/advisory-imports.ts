import type { OwnedDb, Queryable } from "../db/db.ts";

// The imports of the advisories (migration 0085): written by `syncAdvisories`, taken and marked by the comparison job.

/** From this age on the list is called old: the archive is published every day. */
export const ADVISORIES_OLD_MS = 3 * 86_400_000;

/** Whether a list loaded then is old at `at`; one that was never loaded is, and one from the future (a wrong clock). */
export function advisoriesOutdated(loadedAt: Date | null, at: Date): boolean {
  return loadedAt === null || Math.abs(at.getTime() - loadedAt.getTime()) >= ADVISORIES_OLD_MS;
}

/** An import that this process holds until `heldUntil`. */
export interface HeldImport {
  id: number;
  heldUntil: Date;
  /** The Organizations to compare: null for all, else those that failed when it was compared. */
  only: readonly string[] | null;
}

/**
 * Takes the newest import when it was not compared yet, or not with every Organization, and no other API holds it.
 * Older ones that were never compared are done with it: it holds everything they stored.
 */
export async function takeImport(db: OwnedDb, at: Date, until: Date): Promise<HeldImport | null> {
  const { rows } = await db.owner((q) =>
    q.query<{ id: string | number; compared_at: Date | null; failed: string[] }>(
      `UPDATE advisory_imports SET claimed_until = $2
       WHERE id = (SELECT max(id) FROM advisory_imports) AND (compared_at IS NULL OR failed <> '{}')
         AND (claimed_until IS NULL OR claimed_until <= $1)
       RETURNING id, compared_at, failed`,
      [at, until],
    ),
  );
  const row = rows[0];
  if (row === undefined) return null;
  return { id: Number(row.id), heldUntil: until, only: row.compared_at === null ? null : row.failed };
}

/** Holds it for longer (or, with null, gives it back); false when another API has taken it meanwhile. */
export async function holdImport(db: OwnedDb, held: HeldImport, until: Date | null): Promise<boolean> {
  const { rows } = await db.owner((q) =>
    q.query("UPDATE advisory_imports SET claimed_until = $3 WHERE id = $1 AND claimed_until = $2 RETURNING id", [
      held.id,
      held.heldUntil,
      until,
    ]),
  );
  if (rows.length === 0) return false;
  if (until !== null) held.heldUntil = until;
  return true;
}

/**
 * Marks it as compared, and every import before it that never was. `failed` names the Organizations whose turn failed:
 * nobody takes the import for them before `retryAt`.
 */
export async function finishImport(
  db: OwnedDb,
  held: HeldImport,
  at: Date,
  failed: readonly string[],
  retryAt: Date,
): Promise<void> {
  await db.owner((q) =>
    q.query(
      `UPDATE advisory_imports SET compared_at = COALESCE(compared_at, $2), failed = $3::text[],
         claimed_until = CASE WHEN id = $1 AND cardinality($3::text[]) > 0 THEN $4::timestamptz END
       WHERE id = $1 OR (id < $1 AND compared_at IS NULL)`,
      [held.id, at, failed, retryAt],
    ),
  );
}

/**
 * When the list was imported that the Findings of the caller's Organization were made from (outside a tenant: of
 * anybody); null when there is none.
 */
export async function advisoriesLoadedAt(q: Queryable): Promise<Date | null> {
  const { rows } = await q.query<{ at: Date | null }>("SELECT advisories_loaded_at() AS at");
  return rows[0]?.at ?? null;
}

/** When the last import finished, compared or not; null when there never was one. */
export async function lastImportAt(q: Queryable): Promise<Date | null> {
  const { rows } = await q.query<{ at: Date }>(
    "SELECT finished_at AS at FROM advisory_imports ORDER BY id DESC LIMIT 1",
  );
  return rows[0]?.at ?? null;
}
