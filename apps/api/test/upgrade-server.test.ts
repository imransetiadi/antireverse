import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { openDb } from "../src/db/db.ts";
import { singleConnection, tolerateExistingRole } from "../src/db/server.ts";
import { applyEra, eraContext, migrationFiles, snapshotTables } from "./era-seed.ts";

// Slice 28c: the upgrade check on a PostgreSQL server (the server twin of upgrade.test.ts, which walks PGlite). For a
// few earlier versions (migration prefixes 0001…K, each with its era seed), a fresh database is walked to K, then
// started the way the API starts (`openDb` with a URL: the rest of the migrations under the advisory lock) and must
// still hold every row of every table, and serve as ar_app. Runs where AR_TEST_DATABASE_URL is set.
const ADMIN_URL = process.env.AR_TEST_DATABASE_URL;
vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });

describe.skipIf(!ADMIN_URL)("upgrade on a PostgreSQL server", () => {
  const files = migrationFiles();
  // The first, three in between, and the one before the head.
  const prefixes = [
    ...new Set([
      0,
      Math.floor(files.length / 4),
      Math.floor(files.length / 2),
      Math.floor((3 * files.length) / 4),
      files.length - 2,
    ]),
  ];
  const stem = `ar_up_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
  const created: string[] = [];
  const scratch = mkdtempSync(join(tmpdir(), "ar-upgrade-server-"));

  const urlOf = (name: string): string => {
    const url = new URL(ADMIN_URL as string);
    url.pathname = `/${name}`;
    return url.toString();
  };

  afterAll(async () => {
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    for (const name of created) await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.end();
    rmSync(scratch, { recursive: true, force: true });
  });

  it.each(prefixes)("a database at migration %i upgrades to the head with every row kept", async (index) => {
    const name = `${stem}_${index}`;
    created.push(name);
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${name}`);
    await admin.end();

    // Walk to the earlier version, as the owner, one migration and its seed at a time.
    const client = new pg.Client({ connectionString: urlOf(name) });
    await client.connect();
    const walker = singleConnection(client as unknown as pg.PoolClient);
    const ctx = eraContext();
    const step = mkdtempSync(join(scratch, "step-"));
    for (const file of files.slice(0, index + 1)) await applyEra(walker, ctx, step, file, tolerateExistingRole);
    const before = await snapshotTables(walker);
    await client.end();

    const db = await openDb({ databaseUrl: urlOf(name) });
    try {
      const after = await db.owner((q) => snapshotTables(q));
      for (const [table, rows] of before) {
        if (table === "schema_migrations") continue;
        const now = after.get(table);
        expect(now, `${table} is gone at the head`).toBeDefined();
        expect(now?.length ?? 0, `${table} lost rows`).toBeGreaterThanOrEqual(rows.length);
      }
      const applied = await db.owner((q) =>
        q.query<{ n: string }>("SELECT count(*)::text AS n FROM schema_migrations"),
      );
      expect(Number(applied.rows[0]?.n)).toBe(files.length);
      const { rows } = await db.tx("none", (q) => q.query<{ u: string }>("SELECT current_user AS u"));
      expect(rows[0]?.u).toBe("ar_app");
    } finally {
      await db.close();
    }
  });
});
