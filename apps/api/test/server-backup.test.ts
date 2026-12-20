import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { newId } from "@antireverse/protocol/server";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { backupServer, libpqEnvironment, restoreServer } from "../src/backup/server-backup.ts";
import { openDb } from "../src/db/db.ts";
import { SIGNING_KEY_FILE } from "../src/key-files.ts";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
const ADMIN_URL = process.env.AR_TEST_DATABASE_URL;

describe("libpqEnvironment", () => {
  it("splits a URL into PG variables and refuses a wrong scheme without repeating it", () => {
    expect(libpqEnvironment("postgres://u%40x:p%2Fw@db.example:6543/airverse?sslmode=require")).toEqual({
      PGHOST: "db.example",
      PGPORT: "6543",
      PGUSER: "u@x",
      PGPASSWORD: "p/w",
      PGDATABASE: "airverse",
      PGSSLMODE: "require",
    });
    expect(() => libpqEnvironment("mysql://u:secret@h/d")).toThrow(/postgres/);
  });
});

describe.skipIf(!ADMIN_URL)("backup and restore of a server database (slice 28c)", () => {
  const stem = `ar_bk_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
  const names = [`${stem}_a`, `${stem}_b`];
  const dir = mkdtempSync(join(tmpdir(), "ar-server-backup-"));
  const urlOf = (name: string) => {
    const url = new URL(ADMIN_URL as string);
    url.pathname = `/${name}`;
    return url.toString();
  };
  const admin = async (sql: string) => {
    const client = new pg.Client({ connectionString: ADMIN_URL });
    await client.connect();
    await client.query(sql);
    await client.end();
  };

  beforeAll(async () => {
    for (const name of names) await admin(`CREATE DATABASE ${name}`);
  });
  afterAll(async () => {
    for (const name of names) await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    rmSync(dir, { recursive: true, force: true });
  });

  it("restores data and key files into an empty database, and refuses to overwrite one", async () => {
    const org = newId("org");
    const source = await openDb({ databaseUrl: urlOf(names[0] as string) });
    await source.tx({ organizationId: org }, (q) =>
      q.query("INSERT INTO organizations (id, name) VALUES ($1, 'kept')", [org]),
    );
    await source.close();
    const keysA = join(dir, "keys-a");
    const keysB = join(dir, "keys-b");
    for (const d of [keysA]) {
      const { mkdirSync } = await import("node:fs");
      mkdirSync(d);
    }
    writeFileSync(join(keysA, SIGNING_KEY_FILE), '{"secret":"x"}');

    const to = join(dir, "backup");
    const made = backupServer({ url: urlOf(names[0] as string), keyDir: keysA, to });
    expect(made.keys).toEqual([SIGNING_KEY_FILE]);
    expect(() => backupServer({ url: urlOf(names[0] as string), keyDir: keysA, to })).toThrow(/exists/);

    restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to });
    expect(readFileSync(join(keysB, SIGNING_KEY_FILE), "utf8")).toBe('{"secret":"x"}');
    const restored = await openDb({ databaseUrl: urlOf(names[1] as string) });
    const { rows } = await restored.tx({ organizationId: org }, (q) =>
      q.query<{ name: string }>("SELECT name FROM organizations"),
    );
    expect(rows).toEqual([{ name: "kept" }]);
    await restored.close();

    expect(() => restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to })).toThrow(
      /already holds tables/,
    );
    restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to, force: true });
  });

  it("refuses a backup whose file changed", () => {
    const to = join(dir, "backup-tampered");
    backupServer({ url: urlOf(names[0] as string), keyDir: join(dir, "keys-a"), to });
    writeFileSync(join(to, "db.dump"), "tampered");
    expect(() =>
      restoreServer({ url: urlOf(names[1] as string), keyDir: join(dir, "keys-c"), from: to, force: true }),
    ).toThrow(/does not match/);
    expect(existsSync(join(dir, "keys-c"))).toBe(false);
  });
});
