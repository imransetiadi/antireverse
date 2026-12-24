import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { SqlEngine } from "./engine.ts";

/** What to do about a database that a newer version has migrated (slice 64). Without `accept`: refuse. */
export interface NewerDatabase {
  /** `AR_ACCEPT_NEWER_DATABASE`: the newest migration of the database that this version does not have. Another refuses. */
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
 * version, or to another branch. That is refused before anything is applied, unless `newer.accept` names the newest.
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
  checkNewer(done, files, newer);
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

function checkNewer(done: ReadonlyMap<string, string>, own: readonly string[], newer: NewerDatabase): void {
  const unknown = [...done.keys()].filter((name) => !own.includes(name)).sort();
  const newest = unknown.at(-1);
  if (newest === undefined) return;
  const last = own.at(-1) ?? "none";
  if (newer.accept !== newest) {
    const ahead = newest > last && own.every((name) => done.has(name));
    const whose = ahead
      ? `The database was migrated by a newer version of Airverse: it is at ${newest}, this version ends at ${last}. Start the newer version, or restore the backup from before the upgrade (README.md, Backup and restore; in the package OPERATION.md §3.1).`
      : `The database holds a migration that this version does not have, ${newest}: another branch or build of Airverse made it. Start that one, or give this one a database of its own.`;
    throw new Error(
      `${whose} To start this version on it all the same, set AR_ACCEPT_NEWER_DATABASE=${newest} (OPERATION.md §3.1 says what then does not work)`,
    );
  }
  newer.warn?.(
    `AR_ACCEPT_NEWER_DATABASE: this version runs on a database with ${unknown.length} ${unknown.length === 1 ? "migration" : "migrations"} that it does not know, up to ${newest}. Exports leave out tables that it does not know, its retention does not trim them, and a page of the Console that would list something of a new kind may not open`,
  );
}
