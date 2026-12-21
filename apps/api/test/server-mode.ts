import pg from "pg";
import { vi } from "vitest";

// Slice 28e: with `AR_TEST_ALL_ON_SERVER=1` and `AR_TEST_DATABASE_URL` (an administrator connection to a PostgreSQL
// server), every test that opens its own database with `openDb()` (no data directory, no URL) gets a fresh database on
// that server instead of an in-memory PGlite one, dropped when the test closes it. Tests that name a data directory or
// a URL still get exactly that. Without the variables this file changes nothing.

vi.mock("../src/db/db.ts", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/db/db.ts")>();
  const admin = process.env.AR_TEST_DATABASE_URL;
  if (process.env.AR_TEST_ALL_ON_SERVER !== "1" || admin === undefined || admin === "") return original;
  const run = async (sql: string) => {
    const client = new pg.Client({ connectionString: admin });
    await client.connect();
    try {
      await client.query(sql);
    } finally {
      await client.end();
    }
  };
  return {
    ...original,
    openDb: async (options: { dataDir?: string; databaseUrl?: string } = {}) => {
      if (options.dataDir !== undefined || options.databaseUrl) return original.openDb(options);
      const name = `ar_t_${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
      await run(`CREATE DATABASE ${name}`);
      const url = new URL(admin);
      url.pathname = `/${name}`;
      const db = await original.openDb({ databaseUrl: url.toString() });
      const close = db.close.bind(db);
      db.close = async () => {
        await close();
        await run(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      };
      return db;
    },
  };
});
