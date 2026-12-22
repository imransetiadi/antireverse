import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { backupServer, restoreServer } from "../src/backup/server-backup.ts";
import { openDb } from "../src/db/db.ts";
import { singleConnection, tolerateExistingRole } from "../src/db/server.ts";
import { SIGNING_KEY_FILE } from "../src/key-files.ts";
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

  // Slice 30d. OPERATION.md §10: a backup before an upgrade is the way back. The head has tables, columns and functions
  // that the backup does not know, and they hang on the ones it does.
  it.each(prefixes.slice(1))(
    "a backup at migration %i goes back over the upgraded database, row by row",
    async (index) => {
      const name = `${stem}_back_${index}`;
      created.push(name);
      const admin = new pg.Client({ connectionString: ADMIN_URL });
      await admin.connect();
      await admin.query(`CREATE DATABASE ${name}`);
      await admin.end();
      const url = urlOf(name);
      const withClient = async <T>(work: (client: pg.Client) => Promise<T>): Promise<T> => {
        const client = new pg.Client({ connectionString: url });
        await client.connect();
        try {
          return await work(client);
        } finally {
          await client.end();
        }
      };
      // Who may do what: a dump writes an owner's own rights as the default they are. (And it writes a condition with fewer
      // brackets than it was given: they are left out below.)
      const rights = (acl: string) =>
        `(SELECT string_agg(grantee::regrole::text || '=' || privilege_type, ',' ORDER BY grantee::regrole::text, privilege_type) FROM aclexplode(${acl}))`;
      /** Every row, and what is not a row: functions, triggers, policies, indexes, constraints and rights. */
      const everything = () =>
        withClient(async (client) => {
          const shape = await client.query(`SELECT
          (SELECT json_agg(p.proname || pg_get_function_identity_arguments(p.oid) ORDER BY 1::text, p.proname, p.oid::regprocedure::text) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace) AS functions,
          (SELECT json_agg(t.tgname ORDER BY t.tgname) FROM pg_trigger t WHERE NOT t.tgisinternal) AS triggers,
          (SELECT json_agg(p.tablename || '.' || p.policyname ORDER BY p.tablename, p.policyname) FROM pg_policies p) AS policies,
          (SELECT json_agg(i.indexname ORDER BY i.indexname) FROM pg_indexes i WHERE i.schemaname = 'public') AS indexes,
          (SELECT json_agg(c.relname || ' ' || c.relrowsecurity || c.relforcerowsecurity || ' ' || ${rights("coalesce(c.relacl, acldefault('r', c.relowner))")} ORDER BY c.relname)
            FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace) AS relations,
          (SELECT json_agg(a.attrelid::regclass::text || '.' || a.attname || ' ' || ${rights("a.attacl")} ORDER BY a.attrelid::regclass::text, a.attname)
            FROM pg_attribute a WHERE a.attacl IS NOT NULL AND NOT a.attisdropped AND a.attrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)) AS column_rights,
          (SELECT json_agg(p.oid::regprocedure::text || ' ' || ${rights("coalesce(p.proacl, acldefault('f', p.proowner))")} || ' ' || p.prosecdef || ' ' || coalesce(obj_description(p.oid, 'pg_proc'), '') ORDER BY p.oid::regprocedure::text)
            FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace) AS function_rights,
          (SELECT json_agg(c.conrelid::regclass::text || ' ' || c.conname || ' ' || translate(pg_get_constraintdef(c.oid), '()', '') ORDER BY c.conrelid::regclass::text, c.conname)
            FROM pg_constraint c WHERE c.connamespace = 'public'::regnamespace) AS constraints`);
          return { rows: await snapshotTables(client as never), shape: shape.rows };
        });

      const step = mkdtempSync(join(scratch, "back-"));
      await withClient(async (client) => {
        const walker = singleConnection(client as unknown as pg.PoolClient);
        const ctx = eraContext();
        for (const file of files.slice(0, index + 1)) await applyEra(walker, ctx, step, file, tolerateExistingRole);
      });
      const before = await everything();
      const keyDir = join(step, "keys");
      mkdirSync(keyDir);
      writeFileSync(join(keyDir, SIGNING_KEY_FILE), "{}");
      backupServer({ url, keyDir, to: join(step, "backup") });

      await (await openDb({ databaseUrl: url })).close();
      expect((await everything()).rows.size).toBeGreaterThanOrEqual(before.rows.size);
      await restoreServer({ url, keyDir, from: join(step, "backup"), force: true });
      expect(await everything()).toEqual(before);

      // And forward again: the restored database takes the same upgrade once more.
      const again = await openDb({ databaseUrl: url });
      const applied = await again.owner((q) =>
        q.query<{ n: string }>("SELECT count(*)::text AS n FROM schema_migrations"),
      );
      await again.close();
      expect(Number(applied.rows[0]?.n)).toBe(files.length);
    },
  );
});
