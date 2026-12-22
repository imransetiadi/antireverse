import { vi } from "vitest";
import { asAdministrator, createPlainDatabase } from "./plain-user.ts";

// Slice 28e: with `AR_TEST_ALL_ON_SERVER=1` and `AR_TEST_DATABASE_URL` (an administrator connection to a PostgreSQL
// server), every test that opens its own database with `openDb()` (no data directory, no URL) gets a fresh database on
// that server instead of an in-memory PGlite one, owned by an ordinary user, dropped when the test closes it. Tests that name a data directory or
// a URL still get exactly that. Without the variables this file changes nothing.

vi.mock("../src/db/db.ts", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/db/db.ts")>();
  const admin = process.env.AR_TEST_DATABASE_URL;
  if (process.env.AR_TEST_ALL_ON_SERVER !== "1" || admin === undefined || admin === "") return original;
  return {
    ...original,
    openDb: async (options: { dataDir?: string; databaseUrl?: string } = {}) => {
      if (options.dataDir !== undefined || options.databaseUrl) return original.openDb(options);
      const name = `ar_t_${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
      const db = await original.openDb({ databaseUrl: await createPlainDatabase(admin, name) });
      const close = db.close.bind(db);
      db.close = async () => {
        await close();
        await asAdministrator(admin, [`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`]);
      };
      return db;
    },
  };
});
