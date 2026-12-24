import type { OwnedDb, Queryable } from "../db/db.ts";

// The imports of the advisories (migration 0085): written by `syncAdvisories`, taken and marked by the comparison job.

/** From this age on the list is called old: the archive is published every day. */
export const ADVISORIES_OLD_MS = 3 * 86_400_000;

/** Whether a list loaded then is old at `at`; one that was never loaded is. */
export function advisoriesOutdated(loadedAt: Date | null, at: Date): boolean {
  return loadedAt === null || at.getTime() - loadedAt.getTime() >= ADVISORIES_OLD_MS;
}

/** An import that this process holds until `heldUntil`. */
export interface HeldImport {
  id: number;
  heldUntil: Date;
}

/**
 * Takes the newest import when it was not compared yet and no other API holds it. Older ones that were never compared
 * are done with it: it holds everything they stored.
 */
export async function takeImport(db: OwnedDb, at: Date, until: Date): Promise<HeldImport | null> {
  const { rows } = await db.owner((q) =>
    q.query<{ id: string | number }>(
      `UPDATE advisory_imports SET claimed_until = $2
       WHERE id = (SELECT max(id) FROM advisory_imports) AND compared_at IS NULL
         AND (claimed_until IS NULL OR claimed_until <= $1)
       RETURNING id`,
      [at, until],
    ),
  );
  return rows[0] === undefined ? null : { id: Number(rows[0].id), heldUntil: until };
}

/** Holds it for longer (or, with null, gives it back); false when another API has taken it meanwhile. */
export async function holdImport(db: OwnedDb, held: HeldImport, until: Date | null): Promise<boolean> {
  const { rows } = await db.owner((q) =>
    q.query(
      `UPDATE advisory_imports SET claimed_until = $3
       WHERE id = $1 AND compared_at IS NULL AND claimed_until = $2 RETURNING id`,
      [held.id, held.heldUntil, until],
    ),
  );
  if (rows.length === 0) return false;
  if (until !== null) held.heldUntil = until;
  return true;
}

/** Marks it, and every import before it, as compared. */
export async function finishImport(db: OwnedDb, held: HeldImport, at: Date): Promise<void> {
  await db.owner((q) =>
    q.query(
      "UPDATE advisory_imports SET compared_at = $2, claimed_until = NULL WHERE id <= $1 AND compared_at IS NULL",
      [held.id, at],
    ),
  );
}

/** When the list was imported that the Findings were made from; null when none was ever compared. */
export async function advisoriesLoadedAt(q: Queryable): Promise<Date | null> {
  const { rows } = await q.query<{ finished_at: Date }>(
    "SELECT finished_at FROM advisory_imports WHERE compared_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1",
  );
  return rows[0]?.finished_at ?? null;
}

/** When the last import finished, compared or not; null when there never was one. */
export async function lastImportAt(q: Queryable): Promise<Date | null> {
  const { rows } = await q.query<{ at: Date | null }>("SELECT max(finished_at) AS at FROM advisory_imports");
  return rows[0]?.at ?? null;
}
