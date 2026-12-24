import type { Advisory } from "@antireverse/protocol";
import type { OwnedDb, Queryable } from "../db/db.ts";
import { storedSeverity } from "./malware.ts";
import type { SourceStats, VulnerabilitySource } from "./source.ts";

export interface SyncCounts {
  /** Advisories the source yielded (valid ones). */
  received: number;
  inserted: number;
  updated: number;
  unchanged: number;
  /** Entries the source refused (not JSON, not an advisory, or a second record of one id). */
  invalid: number;
  /** Entries beyond a limit of the reader. */
  tooLarge: number;
}

/** How long the row of an import is kept. */
const KEPT_MS = 90 * 86_400_000;
/** Advisories per statement. */
const BATCH = 500;
const IMPORT_LOCK_KEY = 7_283_001_002; // arbitrary, fixed: "Airverse advisories"

/** The npm package names an advisory names, each once. Other ecosystems' entries are kept but never indexed. */
function npmPackages(advisory: Advisory): string[] {
  return [...new Set(advisory.affected.filter((a) => a.package.ecosystem === "npm").map((a) => a.package.name))];
}

/** Stores one batch: what is new or has changed, and the package names of that. */
async function store(q: Queryable, batch: readonly Advisory[], counts: SyncCounts): Promise<void> {
  const rows = batch.map((advisory) => ({
    id: advisory.id,
    aliases: advisory.aliases,
    summary: advisory.summary,
    severity: storedSeverity(advisory),
    ghsa_severity: advisory.database_specific?.severity ?? null,
    cvss: advisory.severity,
    affected: advisory.affected,
    published: advisory.published,
    modified: advisory.modified,
    withdrawn: advisory.withdrawn ?? null,
  }));
  // An advisory that is as it was is not touched, so a Finding made of it meanwhile never waits for this transaction.
  const { rows: changed } = await q.query<{ id: string; inserted: boolean }>(
    `INSERT INTO advisories AS a
       (id, aliases, summary, severity, ghsa_severity, cvss, affected, published, modified, withdrawn, synced_at)
     SELECT i.*, now()
     FROM jsonb_to_recordset($1::jsonb) AS i (id text, aliases text[], summary text, severity text,
       ghsa_severity text, cvss jsonb, affected jsonb, published timestamptz, modified timestamptz,
       withdrawn timestamptz)
     WHERE NOT EXISTS (SELECT 1 FROM advisories s WHERE s.id = i.id AND s.modified = i.modified
       AND s.withdrawn IS NOT DISTINCT FROM i.withdrawn AND s.severity = i.severity)
     ON CONFLICT (id) DO UPDATE SET aliases = EXCLUDED.aliases, summary = EXCLUDED.summary,
       severity = EXCLUDED.severity, ghsa_severity = EXCLUDED.ghsa_severity, cvss = EXCLUDED.cvss,
       affected = EXCLUDED.affected, published = EXCLUDED.published, modified = EXCLUDED.modified,
       withdrawn = EXCLUDED.withdrawn, synced_at = EXCLUDED.synced_at
     RETURNING a.id, a.xmax = 0 AS inserted`,
    [JSON.stringify(rows)],
  );
  const inserted = changed.filter((row) => row.inserted).length;
  counts.inserted += inserted;
  counts.updated += changed.length - inserted;
  counts.unchanged += batch.length - changed.length;
  if (changed.length === 0) return;
  const ids = new Set(changed.map((row) => row.id));
  const packages = batch
    .filter((advisory) => ids.has(advisory.id))
    .flatMap((advisory) => npmPackages(advisory).map((name) => ({ package: name, advisory_id: advisory.id })));
  await q.query("DELETE FROM advisory_packages WHERE advisory_id = ANY($1::text[])", [[...ids]]);
  await q.query(
    `INSERT INTO advisory_packages (package, advisory_id)
     SELECT p.package, p.advisory_id FROM jsonb_to_recordset($1::jsonb) AS p (package text, advisory_id text)`,
    [JSON.stringify(packages)],
  );
}

/**
 * Stores every advisory of `source` in the global advisories table, as the owner (the request role may not write it).
 * All or nothing (plan A7, M3): one transaction, so an archive that turns out to be damaged stores nothing. An
 * advisory whose `modified`, `withdrawn` and severity are unchanged is left as it is. The same transaction writes the
 * row that says the import finished; the API finds it and compares the inventories (D-533). One import at a time: a
 * second one is refused while the first runs. Returns counts only.
 */
export async function syncAdvisories(
  db: OwnedDb,
  source: VulnerabilitySource & { stats?: SourceStats },
  options: { now?: (() => Date) | undefined } = {},
): Promise<SyncCounts> {
  const now = options.now ?? (() => new Date());
  const counts: SyncCounts = { received: 0, inserted: 0, updated: 0, unchanged: 0, invalid: 0, tooLarge: 0 };
  await db.owner(async (q) => {
    const { rows } = await q.query<{ got: boolean }>("SELECT pg_try_advisory_xact_lock($1) AS got", [IMPORT_LOCK_KEY]);
    if (rows[0]?.got !== true) throw new Error("Another import of the advisories is running.");
    const seen = new Set<string>();
    let repeated = 0;
    let batch: Advisory[] = [];
    for await (const advisory of source.advisories()) {
      if (seen.has(advisory.id)) {
        repeated++;
        continue;
      }
      seen.add(advisory.id);
      batch.push(advisory);
      if (batch.length === BATCH) {
        await store(q, batch, counts);
        batch = [];
      }
    }
    if (batch.length > 0) await store(q, batch, counts);
    counts.received = seen.size;
    counts.invalid = (source.stats?.invalid ?? 0) + repeated;
    counts.tooLarge = source.stats?.tooLarge ?? 0;
    if (counts.received === 0) return;
    const at = now();
    await q.query("INSERT INTO advisory_imports (finished_at, received, stored, left_out) VALUES ($1, $2, $3, $4)", [
      at,
      counts.received,
      counts.inserted + counts.updated,
      counts.invalid + counts.tooLarge,
    ]);
    await q.query("DELETE FROM advisory_imports WHERE finished_at < $1", [new Date(at.getTime() - KEPT_MS)]);
  });
  return counts;
}
