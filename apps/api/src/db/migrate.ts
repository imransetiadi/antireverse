import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { SqlEngine } from "./engine.ts";

/** What to do about a database that a newer version has migrated (slice 64). Without `accept`: refuse. */
export interface NewerDatabase {
  /** `AR_ACCEPT_NEWER_DATABASE`: the name of the newest migration that the database holds. Any other name refuses. */
  accept?: string | undefined;
  /** Told once when `accept` let this version start. */
  warn?: ((line: string) => void) | undefined;
}

/**
 * Applies every `.sql` file of `directory` that is not recorded yet, in name order, one transaction per
 * file. Returns the names applied by this call. A file that changed after it was applied is an error.
 * Must run as the database owner, before the session switches to the request role.
 *
 * Migrations are never undone, so a database that holds one that this version does not have belongs to a newer
 * version. That is refused before anything is applied, unless `newer.accept` names the newest of them.
 */
export async function migrate(
  pg: SqlEngine,
  directory: string,
  /** What actually runs for a file; the checksum is always of the file itself. */
  prepare: (sql: string) => string = (sql) => sql,
  newer: NewerDatabase = {},
): Promise<string[]> {
  await pg.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version text PRIMARY KEY,
    checksum text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
  )`);
  const recorded = await pg.query<{ version: string; checksum: string }>(
    "SELECT version, checksum FROM schema_migrations",
  );
  const done = new Map(recorded.rows.map((row) => [row.version, row.checksum]));

  const applied: string[] = [];
  const files = readdirSync(directory)
    .filter((name) => name.endsWith(".sql"))
    .sort();
  checkNewer([...done.keys()].filter((name) => !files.includes(name)).sort(), files.at(-1), newer);
  for (const file of files) {
    const sql = readFileSync(join(directory, file), "utf8");
    const checksum = createHash("sha256").update(sql).digest("hex");
    const known = done.get(file);
    if (known !== undefined) {
      if (known !== checksum) throw new Error(`Migration ${file} changed after it was applied.`);
      continue;
    }
    await pg.transaction(async (tx) => {
      await tx.exec(prepare(sql));
      await tx.query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)", [file, checksum]);
    });
    applied.push(file);
  }
  return applied;
}

function checkNewer(unknown: readonly string[], own: string | undefined, { accept, warn }: NewerDatabase): void {
  const newest = unknown.at(-1);
  if (newest === undefined) return;
  if (accept !== newest) {
    throw new Error(
      `The database was migrated by a newer version of Airverse: it is at ${newest}, this version ends at ${own}. Start the newer version, or restore the backup from before the upgrade (OPERATION.md §3.1). To start this version on it all the same, set AR_ACCEPT_NEWER_DATABASE=${newest}`,
    );
  }
  warn?.(
    `AR_ACCEPT_NEWER_DATABASE: this version runs on a database that a newer one migrated (${unknown.length} ${unknown.length === 1 ? "migration" : "migrations"} it does not know, up to ${newest}). What the newer version added is left out of exports and is not trimmed by the retention`,
  );
}
