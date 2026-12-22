import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { newId } from "@antireverse/protocol/server";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  backupName,
  backupServer,
  libpqEnvironment,
  removeOldBackups,
  restoreServer,
} from "../src/backup/server-backup.ts";
import { runServerBackupCli } from "../src/backup/server-cli.ts";
import { openDb } from "../src/db/db.ts";
import { SIGNING_KEY_FILE } from "../src/key-files.ts";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
const ADMIN_URL = process.env.AR_TEST_DATABASE_URL;
const CLI = fileURLToPath(new URL("../src/backup/server-cli.ts", import.meta.url));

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

describe("the name of a backup, and which old ones --keep removes (slice 30d)", () => {
  const dir = mkdtempSync(join(tmpdir(), "ar-old-backups-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const NOW = new Date("2026-12-22T03:00:00Z");
  const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
  const write = (into: string, name: string, manifest: unknown) => {
    mkdirSync(join(into, name), { recursive: true });
    if (manifest !== undefined) writeFileSync(join(into, name, "manifest.json"), JSON.stringify(manifest));
    return name;
  };
  const complete = (into: string, at: Date) =>
    write(into, backupName(at), { format: 2, kind: "postgres-server", created_at: at.toISOString(), files: [] });

  it("names a backup by its UTC time, so that the names sort by age", () => {
    expect(backupName(new Date("2026-01-02T03:04:05.678Z"))).toBe("airverse-20260102T030405Z");
  });

  it("removes complete backups older than the days given, and says which", () => {
    const into = join(dir, "ordinary");
    const old = [daysAgo(36), daysAgo(90)].map((at) => complete(into, at));
    const kept = [daysAgo(0), daysAgo(1), daysAgo(34.9)].map((at) => complete(into, at));
    expect(removeOldBackups(into, 35, NOW)).toEqual([...old].sort());
    expect(readdirSync(into).sort()).toEqual([...kept].sort());
  });

  it("never removes the newest backup, however old", () => {
    const into = join(dir, "stale");
    complete(into, daysAgo(400));
    const newest = complete(into, daysAgo(300));
    removeOldBackups(into, 35, NOW);
    expect(readdirSync(into)).toEqual([newest]);
  });

  it("touches nothing that is not one of this command's own complete backups", () => {
    const into = join(dir, "mixed");
    const at = daysAgo(100);
    const good = { format: 2, kind: "postgres-server", created_at: at.toISOString(), files: [] };
    complete(into, NOW);
    const others = [
      write(into, "before-the-upgrade", good),
      write(into, `${backupName(at)}.partial-1-ab`, good),
      write(into, backupName(daysAgo(101)), undefined),
      write(into, backupName(daysAgo(102)), { ...good, kind: "something-else" }),
      // The name says old, the manifest says new: one of the two is wrong, so it stays.
      write(into, backupName(daysAgo(103)), { ...good, created_at: NOW.toISOString() }),
    ];
    const elsewhere = join(dir, "elsewhere");
    complete(elsewhere, daysAgo(104));
    symlinkSync(join(elsewhere, backupName(daysAgo(104))), join(into, backupName(daysAgo(104))), "dir");
    writeFileSync(join(into, backupName(daysAgo(105))), "a file");
    expect(removeOldBackups(into, 35, NOW)).toEqual([]);
    expect(readdirSync(into)).toHaveLength(others.length + 3);
    expect(readdirSync(elsewhere)).toHaveLength(1);
  });
});

describe("the command line (slice 30d)", () => {
  const cli = async (...argv: string[]) => {
    const lines: string[] = [];
    const print = (line: string) => void lines.push(line);
    // A port nobody listens on: a command that gets as far as the database fails there.
    const env = { AR_DATABASE_URL: "postgres://u:secret-word@127.0.0.1:1/d" };
    return {
      code: await runServerBackupCli(argv, { env, cwd: tmpdir(), print, error: print }),
      text: lines.join("\n"),
    };
  };

  it.each([
    [["backup", "--key-dir", "k"], /--to <directory> or --into <directory>/],
    [["backup", "--key-dir", "k", "--to", "a", "--into", "b"], /--to or --into, not both/],
    [["backup", "--key-dir", "k", "--to", "a", "--keep", "35"], /--keep goes with --into/],
    [["backup", "--key-dir", "k", "--into", "a", "--keep", "0"], /--keep needs a whole number of days, 1 or more/],
    [["backup", "--key-dir", "k", "--into", "a", "--keep", "35d"], /--keep needs a whole number of days, 1 or more/],
    [["restore", "--key-dir", "k", "--into", "a"], /Unknown option --into for restore/],
    [["restore", "--key-dir", "k", "--from", "a", "--keep", "3"], /Unknown option --keep for restore/],
  ])("refuses %j as usage", async (argv, message) => {
    const { code, text } = await cli(...argv);
    expect(text).toMatch(message);
    expect(code).toBe(2);
  });

  it("a backup that fails leaves nothing behind, removes no old one and does not print the password", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ar-cli-backup-"));
    try {
      const keys = join(dir, "keys");
      mkdirSync(keys);
      writeFileSync(join(keys, SIGNING_KEY_FILE), "{}");
      const into = join(dir, "backups");
      for (const at of ["2020-01-01T00:00:00.000Z", "2020-01-02T00:00:00.000Z"]) {
        mkdirSync(join(into, backupName(new Date(at))), { recursive: true });
        const manifest = { format: 2, kind: "postgres-server", created_at: at, files: [] };
        writeFileSync(join(into, backupName(new Date(at)), "manifest.json"), JSON.stringify(manifest));
      }
      const { code, text } = await cli("backup", "--key-dir", keys, "--into", into, "--keep", "1");
      expect(code).toBe(1);
      expect(text).toMatch(/pg_dump failed/);
      expect(text).not.toContain("secret-word");
      expect(readdirSync(into)).toHaveLength(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a key directory without the signing key: a backup without it is not whole", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ar-cli-nokeys-"));
    try {
      const { code, text } = await cli("backup", "--key-dir", dir, "--to", join(dir, "backup"));
      expect(code).toBe(1);
      expect(text).toMatch(/holds no signing-key\.json/);
      expect(readdirSync(dir)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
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
    mkdirSync(keysA);
    writeFileSync(join(keysA, SIGNING_KEY_FILE), '{"secret":"x"}');

    const to = join(dir, "backup");
    const made = backupServer({ url: urlOf(names[0] as string), keyDir: keysA, to });
    expect(made.keys).toEqual([SIGNING_KEY_FILE]);
    expect(() => backupServer({ url: urlOf(names[0] as string), keyDir: keysA, to })).toThrow(/exists/);

    await restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to });
    expect(readFileSync(join(keysB, SIGNING_KEY_FILE), "utf8")).toBe('{"secret":"x"}');
    const restored = await openDb({ databaseUrl: urlOf(names[1] as string) });
    const { rows } = await restored.tx({ organizationId: org }, (q) =>
      q.query<{ name: string }>("SELECT name FROM organizations"),
    );
    expect(rows).toEqual([{ name: "kept" }]);
    await restored.close();

    await expect(restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to })).rejects.toThrow(
      /already holds tables/,
    );
    await restoreServer({ url: urlOf(names[1] as string), keyDir: keysB, from: to, force: true });
  });

  it("refuses a backup whose file changed", async () => {
    const to = join(dir, "backup-tampered");
    backupServer({ url: urlOf(names[0] as string), keyDir: join(dir, "keys-a"), to });
    writeFileSync(join(to, "db.dump"), "tampered");
    await expect(
      restoreServer({ url: urlOf(names[1] as string), keyDir: join(dir, "keys-c"), from: to, force: true }),
    ).rejects.toThrow(/does not match/);
    expect(existsSync(join(dir, "keys-c"))).toBe(false);
  });

  /** A database with one Organization called `name`, a key directory, and a backup of both. */
  async function kept(label: string, name: string) {
    const database = `${stem}_${label}`;
    names.push(database);
    await admin(`CREATE DATABASE ${database}`);
    const url = urlOf(database);
    const org = newId("org");
    const db = await openDb({ databaseUrl: url });
    await db.tx({ organizationId: org }, (q) =>
      q.query("INSERT INTO organizations (id, name) VALUES ($1, $2)", [org, name]),
    );
    await db.close();
    const keyDir = join(dir, `keys-${label}`);
    mkdirSync(keyDir);
    writeFileSync(join(keyDir, SIGNING_KEY_FILE), `key of ${name}`);
    const query = async (sql: string) => {
      const client = new pg.Client({ connectionString: url });
      await client.connect();
      try {
        return (await client.query(sql)).rows;
      } finally {
        await client.end();
      }
    };
    return { url, keyDir, query, names: () => query("SELECT name FROM organizations ORDER BY name") };
  }

  it("--into makes a folder named by the time, with every file private to its owner, and --keep clears old ones", async () => {
    const { url, keyDir } = await kept("into", "nightly");
    const into = join(dir, "nightly");
    const lines: string[] = [];
    const io = {
      env: { AR_DATABASE_URL: url },
      cwd: dir,
      print: (line: string) => void lines.push(line),
      error: (line: string) => void lines.push(line),
    };
    const old = "2020-01-01T00:00:00.000Z";
    mkdirSync(join(into, backupName(new Date(old))), { recursive: true });
    const manifest = { format: 2, kind: "postgres-server", created_at: old, files: [] };
    writeFileSync(join(into, backupName(new Date(old)), "manifest.json"), JSON.stringify(manifest));
    expect(
      await runServerBackupCli(["backup", "--into", "nightly", "--key-dir", keyDir, "--keep", "35"], io),
      lines.join("\n"),
    ).toBe(0);
    const [made, ...more] = readdirSync(into);
    expect(more).toEqual([]);
    expect(made).toMatch(/^airverse-\d{8}T\d{6}Z$/);
    expect(lines.join("\n")).toContain(join(into, made as string));
    expect(lines.join("\n")).toContain(`Removed, older than 35 days: ${backupName(new Date(old))}`);
    for (const path of ["", "keys", "db.dump", "manifest.json", `keys/${SIGNING_KEY_FILE}`])
      expect(statSync(join(into, made as string, path)).mode & 0o077, path).toBe(0);
  });

  /** What a restore replaces: every table, policy, index, function and row count, and the key directory. */
  const stateOf = async (live: Awaited<ReturnType<typeof kept>>) => ({
    shape: await live.query(`SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'public')::int AS tables,
      (SELECT count(*) FROM pg_policies)::int AS policies, (SELECT count(*) FROM pg_indexes)::int AS indexes,
      (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace)::int AS functions`),
    names: await live.names(),
    keys: readdirSync(live.keyDir).map((name) => [name, readFileSync(join(live.keyDir, name), "utf8")]),
  });
  /** A folder with a `pg_restore` that starts the real one and spoils its work; put first on PATH. */
  const spoiled = (label: string, script: string) => {
    const bin = join(dir, `bin-${label}`);
    mkdirSync(bin);
    const real = execFileSync("sh", ["-c", "command -v pg_restore"], { encoding: "utf8" }).trim();
    writeFileSync(join(bin, "pg_restore"), `#!/bin/sh\n${script.replaceAll("REAL", real)}\n`, { mode: 0o755 });
    return `${bin}:${process.env.PATH}`;
  };

  it("a restore from a dump that breaks off leaves the data and the keys as they were", async () => {
    const live = await kept("live", "live data");
    const other = await kept("other", "other data");
    const from = join(dir, "backup-cut");
    backupServer({ url: other.url, keyDir: other.keyDir, to: from });
    // The dump lacks its end, and the manifest agrees with it: only pg_restore finds out, at the rows.
    const cut = readFileSync(join(from, "db.dump")).subarray(0, -500);
    writeFileSync(join(from, "db.dump"), cut);
    const manifest = JSON.parse(readFileSync(join(from, "manifest.json"), "utf8"));
    manifest.files[0].bytes = cut.length;
    manifest.files[0].sha256 = createHash("sha256").update(cut).digest("hex");
    writeFileSync(join(from, "manifest.json"), JSON.stringify(manifest));
    const before = await stateOf(live);
    await expect(restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true })).rejects.toThrow(
      /pg_restore failed/,
    );
    expect(await stateOf(live)).toEqual(before);
  });

  it("a restore whose pg_restore fails after all its SQL is not kept", async () => {
    const live = await kept("late", "live data");
    const other = await kept("late2", "other data");
    const from = join(dir, "backup-late");
    backupServer({ url: other.url, keyDir: other.keyDir, to: from });
    const before = await stateOf(live);
    vi.stubEnv("PATH", spoiled("late", 'REAL "$@"; echo "the disk went away" >&2; exit 1'));
    try {
      await expect(restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true })).rejects.toThrow(
        /pg_restore failed: the disk went away/,
      );
    } finally {
      vi.unstubAllEnvs();
    }
    expect(await stateOf(live)).toEqual(before);
  });

  it("a restore killed half-way leaves the data as it was, and the next one works", async () => {
    const live = await kept("killed", "live data");
    const other = await kept("killed2", "other data");
    const from = join(dir, "backup-killed");
    backupServer({ url: other.url, keyDir: other.keyDir, to: from });
    const before = await stateOf(live);
    const waiting = async () =>
      (
        await live.query(`SELECT state FROM pg_stat_activity WHERE datname = current_database()
          AND application_name = 'psql'`)
      ).map((row) => row.state.split(" ")[0]);
    // The old tables are dropped and half of the new ones made: psql waits for the rest when the command is killed.
    const marker = join(dir, "half-way");
    const path = spoiled("killed", `REAL "$@" | head -c 200000; touch "${marker}"; exec sleep 5`);
    const child = spawn(
      process.execPath,
      ["--import", "tsx", CLI, "restore", "--from", from, "--key-dir", live.keyDir, "--force"],
      { env: { ...process.env, PATH: path, AR_DATABASE_URL: live.url }, stdio: "ignore" },
    );
    const closed = new Promise((resolve) => child.on("close", (_code, signal) => resolve(signal)));
    await vi.waitFor(() => expect(existsSync(marker)).toBe(true), { timeout: 30_000 });
    await vi.waitFor(async () => expect(await waiting()).toEqual(["idle"]), { timeout: 30_000 });
    child.kill("SIGKILL");
    expect(await closed).toBe("SIGKILL");
    // The killed command's session at the server ends by itself: only then is it settled what it left.
    await vi.waitFor(async () => expect(await waiting()).toEqual([]), { timeout: 20_000 });
    const after = await stateOf(live);
    expect(after.shape).toEqual(before.shape);
    // The live key is the old one; the copy the killed command had made lies beside it under its own name.
    expect(after.keys[0]).toEqual(before.keys[0]);
    await restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true });
    expect(await live.names()).toEqual([{ name: "other data" }]);
    expect(readFileSync(join(live.keyDir, SIGNING_KEY_FILE), "utf8")).toBe("key of other data");
  });

  it("--force does not replace a database that is not Airverse's", async () => {
    const live = await kept("foreign", "live data");
    const from = join(dir, "backup-foreign");
    backupServer({ url: live.url, keyDir: live.keyDir, to: from });
    const foreign = `${stem}_foreign2`;
    names.push(foreign);
    await admin(`CREATE DATABASE ${foreign}`);
    const client = new pg.Client({ connectionString: urlOf(foreign) });
    await client.connect();
    await client.query("CREATE TABLE invoices (id int); INSERT INTO invoices VALUES (1)");
    await client.end();
    await expect(
      restoreServer({ url: urlOf(foreign), keyDir: join(dir, "keys-foreign"), from, force: true }),
    ).rejects.toThrow(/not Airverse's/);
    const again = new pg.Client({ connectionString: urlOf(foreign) });
    await again.connect();
    expect((await again.query("SELECT id FROM invoices")).rows).toEqual([{ id: 1 }]);
    await again.end();
  });

  it("a restore whose keys cannot be written does not touch the database", async () => {
    const live = await kept("nokeydir", "live data");
    const other = await kept("nokeydir2", "other data");
    const from = join(dir, "backup-nokeydir");
    backupServer({ url: other.url, keyDir: other.keyDir, to: from });
    writeFileSync(join(dir, "a-file"), "");
    await expect(restoreServer({ url: live.url, keyDir: join(dir, "a-file"), from, force: true })).rejects.toThrow();
    expect(await live.names()).toEqual([{ name: "live data" }]);
  });

  it("refuses to restore while something else is connected as the same user, as a running API is", async () => {
    const live = await kept("busy", "live data");
    const from = join(dir, "backup-busy");
    backupServer({ url: live.url, keyDir: live.keyDir, to: from });
    const running = await openDb({ databaseUrl: live.url });
    try {
      await running.owner((q) => q.query("SELECT 1"));
      await expect(restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true })).rejects.toThrow(
        /another connection .* stop the API/i,
      );
    } finally {
      await running.close();
    }
    await restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true });
    expect(await live.names()).toEqual([{ name: "live data" }]);
  });

  it("refuses a manifest that names a key file this version does not know", async () => {
    const live = await kept("strange", "live data");
    const from = join(dir, "backup-strange");
    backupServer({ url: live.url, keyDir: live.keyDir, to: from });
    for (const name of ["authorized_keys", "sub/signing-key.json"]) {
      const copy = join(dir, `backup-strange-${name.length}`);
      cpSync(from, copy, { recursive: true });
      mkdirSync(join(copy, "keys", "sub"));
      writeFileSync(join(copy, "keys", name), "x");
      const manifest = JSON.parse(readFileSync(join(copy, "manifest.json"), "utf8"));
      const sha256 = createHash("sha256").update("x").digest("hex");
      manifest.files.push({ path: `keys/${name}`, bytes: 1, sha256 });
      writeFileSync(join(copy, "manifest.json"), JSON.stringify(manifest));
      const target = join(dir, `keys-strange-${name.length}`);
      await expect(restoreServer({ url: live.url, keyDir: target, from: copy, force: true })).rejects.toThrow(
        /does not belong in a backup/,
      );
      expect(existsSync(target)).toBe(false);
    }
  });
});
