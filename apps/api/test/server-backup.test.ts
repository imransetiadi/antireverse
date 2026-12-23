import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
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

/** Made-up backups: what `--keep` reads of one is its name and its manifest. */
const daysBefore = (now: Date, days: number) => new Date(now.getTime() - days * 86_400_000);
const manifestOf = (at: Date, signingKey = "a") => ({
  format: 2,
  kind: "postgres-server",
  created_at: at.toISOString(),
  files: [{ path: `keys/${SIGNING_KEY_FILE}`, bytes: 1, sha256: signingKey.repeat(64) }],
});
const makeBackup = (into: string, name: string, manifest: unknown) => {
  mkdirSync(join(into, name), { recursive: true });
  if (manifest !== undefined) writeFileSync(join(into, name, "manifest.json"), JSON.stringify(manifest));
  return name;
};

describe("the name of a backup, and which old ones --keep removes (slice 30d)", () => {
  const dir = mkdtempSync(join(tmpdir(), "ar-old-backups-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const NOW = new Date("2026-12-22T03:00:00Z");
  const complete = (into: string, days: number, signingKey?: string) =>
    makeBackup(into, backupName(daysBefore(NOW, days)), manifestOf(daysBefore(NOW, days), signingKey));
  const removeOld = (into: string, just: string) => removeOldBackups({ into, days: 35, just, now: NOW });

  it("names a backup by its UTC time, so that the names sort by age", () => {
    expect(backupName(new Date("2026-01-02T03:04:05.678Z"))).toBe("airverse-20260102T030405Z");
  });

  it("removes complete backups older than the days given, and says which", () => {
    const into = join(dir, "ordinary");
    const old = [36, 90].map((days) => complete(into, days));
    const kept = [0, 1, 34.9].map((days) => complete(into, days));
    expect(removeOld(into, kept[0] as string)).toEqual([...old].sort());
    expect(readdirSync(into).sort()).toEqual([...kept].sort());
  });

  it("always keeps the newest three: a clock that jumps ahead makes every backup old", () => {
    const into = join(dir, "jump");
    const [just, ...before] = [0, 800, 801, 802, 803].map((days) => complete(into, days));
    removeOld(into, just as string);
    expect(readdirSync(into).sort()).toEqual([just, before[0], before[1]].sort());
  });

  it("leaves the backups of another installation, or of another identity, alone", () => {
    const into = join(dir, "shared");
    const others = [40, 50, 60, 70].map((days) => complete(into, days, "b"));
    const own = [0, 1, 2, 41].map((days) => complete(into, days));
    expect(removeOld(into, own[0] as string)).toEqual([own[3]]);
    expect(readdirSync(into).sort()).toEqual([...others, ...own.slice(0, 3)].sort());
  });

  it("touches nothing that is not one of this command's own complete backups", () => {
    const into = join(dir, "mixed");
    const at = daysBefore(NOW, 100);
    const just = [0, 1, 2].map((days) => complete(into, days))[0] as string;
    const name = (days: number) => backupName(daysBefore(NOW, days));
    makeBackup(into, "before-the-upgrade", manifestOf(at));
    makeBackup(into, `${backupName(at)}.partial-1-ab`, manifestOf(at));
    makeBackup(into, name(101), undefined);
    makeBackup(into, name(102), { ...manifestOf(daysBefore(NOW, 102)), kind: "something-else" });
    // The name says old, the manifest says new: one of the two is wrong, so it stays.
    makeBackup(into, name(103), manifestOf(NOW));
    const elsewhere = join(dir, "elsewhere");
    complete(elsewhere, 104);
    symlinkSync(join(elsewhere, name(104)), join(into, name(104)), "dir");
    writeFileSync(join(into, name(105)), "a file");
    const before = readdirSync(into);
    expect(removeOld(into, just)).toEqual([]);
    expect(readdirSync(into)).toEqual(before);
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
      const before = [1, 2, 3, 4].map((days) => daysBefore(new Date("2020-01-05T00:00:00Z"), days));
      for (const at of before) makeBackup(into, backupName(at), manifestOf(at));
      const { code, text } = await cli("backup", "--key-dir", keys, "--into", into, "--keep", "1");
      expect(code).toBe(1);
      expect(text).toMatch(/pg_dump failed/);
      expect(text).not.toContain("secret-word");
      expect(readdirSync(into)).toHaveLength(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  /** Stand-ins on PATH: a dump of so many bytes that takes no room on the disk, and reads back. */
  const standIns = (dir: string, bytes: number) => {
    const tool = (name: string, script: string) =>
      writeFileSync(join(dir, name), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
    tool("pg_dump", `while [ "$1" != --file ]; do shift; done; truncate -s ${bytes} "$2"`);
    tool("pg_restore", "exit 0");
    vi.stubEnv("PATH", `${dir}:${process.env.PATH}`);
  };

  // The rights of a folder do not stop the superuser: runs where the tests run as an ordinary user, as in CI.
  it.skipIf(process.getuid?.() === 0)(
    "says that the backup is complete when an old one cannot be removed",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "ar-cli-clear-"));
      const into = join(dir, "backups");
      const names = [1, 2, 3].map((days) => {
        const at = daysBefore(new Date("2020-01-05T00:00:00Z"), days);
        const manifest = manifestOf(at);
        for (const file of manifest.files) file.sha256 = createHash("sha256").update("{}").digest("hex");
        return makeBackup(into, backupName(at), manifest);
      });
      const oldest = join(into, names[2] as string);
      try {
        writeFileSync(join(dir, SIGNING_KEY_FILE), "{}");
        standIns(dir, 10);
        chmodSync(oldest, 0o500);
        const { code, text } = await cli("backup", "--key-dir", dir, "--into", into, "--keep", "35");
        expect(text).toMatch(/Backed up to .*\nThe backup is complete, but the older ones could not be cleared: /);
        expect(code).toBe(1);
      } finally {
        vi.unstubAllEnvs();
        chmodSync(oldest, 0o700);
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it("reads files of any size to check them: a dump may pass 2 GiB", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ar-cli-large-"));
    try {
      writeFileSync(join(dir, SIGNING_KEY_FILE), "{}");
      standIns(dir, 2_202_009_600);
      const { code, text } = await cli("backup", "--key-dir", dir, "--to", join(dir, "backup"));
      expect(text).toMatch(/Backed up to .*: 22020096\d\d bytes/);
      expect(code).toBe(0);
    } finally {
      vi.unstubAllEnvs();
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
    const signingKey = createHash("sha256").update("key of nightly").digest("hex");
    const old = [1, 2, 3].map((days) => daysBefore(new Date("2020-01-05T00:00:00Z"), days));
    for (const at of old) {
      const manifest = manifestOf(at);
      for (const file of manifest.files) file.sha256 = signingKey;
      makeBackup(into, backupName(at), manifest);
    }
    const partial = makeBackup(into, "airverse-20200101T000000Z.partial-1-0a", undefined);
    expect(
      await runServerBackupCli(["backup", "--into", "nightly", "--key-dir", keyDir, "--keep", "35"], io),
      lines.join("\n"),
    ).toBe(0);
    const said = lines.join("\n");
    const made = readdirSync(into).filter((name) => !name.startsWith("airverse-2020"))[0] as string;
    expect(made).toMatch(/^airverse-\d{8}T\d{6}Z$/);
    expect(said).toContain(join(into, made));
    expect(said).toContain(`Removed, older than 35 days: ${backupName(old[2] as Date)}`);
    expect(said).toContain(`Left by a backup that was interrupted, remove by hand: ${partial}`);
    expect(readdirSync(into)).toHaveLength(4);
    for (const path of ["", "keys", "db.dump", "manifest.json", `keys/${SIGNING_KEY_FILE}`])
      expect(statSync(join(into, made, path)).mode & 0o077, path).toBe(0);
  });

  /** What a restore replaces: every table, policy, index and function, the rows of one, and the key directory. */
  const stateOf = async (live: Awaited<ReturnType<typeof kept>>) => ({
    shape: await live.query(`SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'public')::int AS tables,
      (SELECT count(*) FROM pg_policies)::int AS policies, (SELECT count(*) FROM pg_indexes)::int AS indexes,
      (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace)::int AS functions`),
    names: await live.names(),
    keys: readdirSync(live.keyDir).map((name) => [name, readFileSync(join(live.keyDir, name), "utf8")]),
  });
  /** Runs `work` with `tool` replaced on PATH by a script of its own; REAL in it is the real one. */
  const withTool = async (tool: "psql" | "pg_restore", script: string, work: (path: string) => Promise<void>) => {
    const bin = mkdtempSync(join(dir, "bin-"));
    const real = execFileSync("sh", ["-c", `command -v ${tool}`], { encoding: "utf8" }).trim();
    writeFileSync(join(bin, tool), `#!/bin/sh\n${script.replaceAll("REAL", real)}\n`, { mode: 0o755 });
    const path = `${bin}:${process.env.PATH}`;
    vi.stubEnv("PATH", path);
    try {
      await work(path);
    } finally {
      vi.unstubAllEnvs();
    }
  };
  /** In such a script: only for the call that writes the SQL of a dump, or runs it. The others go to the real tool. */
  const LOADING = 'case "$*" in *--file=-*) ;; *) exec REAL "$@" ;; esac;';
  /** Two installations, and a backup of the second. */
  const twoWithBackup = async (label: string) => {
    const live = await kept(label, "live data");
    const other = await kept(`${label}_2`, "other data");
    const from = join(dir, `backup-${label}`);
    backupServer({ url: other.url, keyDir: other.keyDir, to: from });
    const restore = () => restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true });
    return { live, other, from, restore };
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

  it("a restore whose pg_restore fails after all its SQL is not kept, large objects in the database or not", async () => {
    const { live, other, from } = await twoWithBackup("late");
    // pg_restore wraps large objects in a BEGIN and COMMIT of its own, which would end the restore's transaction.
    await other.query("SELECT lo_from_bytea(0, 'an object')");
    const withObject = `${from}-object`;
    backupServer({ url: other.url, keyDir: other.keyDir, to: withObject });
    const before = await stateOf(live);
    await withTool("pg_restore", `${LOADING} REAL "$@"; echo "the disk went away" >&2; exit 1`, async () => {
      for (const one of [from, withObject])
        await expect(restoreServer({ url: live.url, keyDir: live.keyDir, from: one, force: true })).rejects.toThrow(
          /pg_restore failed: the disk went away/,
        );
    });
    expect(await stateOf(live)).toEqual(before);
  });

  it("names pg_restore when a dump breaks off in the middle of a row, and not what psql says of half a row", async () => {
    const { live, restore } = await twoWithBackup("half");
    const before = await stateOf(live);
    const half = `REAL "$@" 2>/dev/null | sed "/^COPY public.schema_migrations /q"; printf 0001_ha; echo "end of file" >&2; exit 1`;
    await withTool("pg_restore", `${LOADING} ${half}`, async () => {
      for (let i = 0; i < 4; i++) await expect(restore()).rejects.toThrow(/^pg_restore failed: end of file/);
    });
    expect(await stateOf(live)).toEqual(before);
  });

  it("says why, every time, when the server refuses a statement of the dump", async () => {
    const { live, from, other } = await twoWithBackup("refused");
    for (const one of [live, other]) await one.query("CREATE COLLATION public.own_order (locale = 'C')");
    const withCollation = `${from}-collation`;
    backupServer({ url: other.url, keyDir: other.keyDir, to: withCollation });
    const before = await stateOf(live);
    for (let i = 0; i < 8; i++)
      await expect(
        restoreServer({ url: live.url, keyDir: live.keyDir, from: withCollation, force: true }),
      ).rejects.toThrow(/psql failed: .*"own_order".* already exists/);
    expect(await stateOf(live)).toEqual(before);
  });

  it("ends when psql ends before it has read a large dump", async () => {
    const { live, restore } = await twoWithBackup("gone");
    const before = await stateOf(live);
    const lots = 'head -c 20000000 /dev/zero | tr "\\0" "-"';
    await withTool("pg_restore", `${LOADING} ${lots}`, async () => {
      await withTool("psql", `${LOADING} echo "no room" >&2; exit 2`, async () => {
        for (let i = 0; i < 8; i++) await expect(restore()).rejects.toThrow(/psql failed: no room/);
      });
    });
    expect(await stateOf(live)).toEqual(before);
  });

  /** Starts the command in a process of its own, kills it once psql's session is as `when` says, and waits for its end. */
  const killedWhen = async (
    live: Awaited<ReturnType<typeof kept>>,
    from: string,
    signal: NodeJS.Signals,
    when: (session: { state: string; query: string }) => boolean,
  ) => {
    const sessions = () =>
      live.query(`SELECT state, query FROM pg_stat_activity WHERE datname = current_database()
        AND application_name = 'psql'`);
    const args = ["restore", "--from", from, "--key-dir", live.keyDir, "--force"];
    const child = spawn(process.execPath, ["--import", "tsx", CLI, ...args], {
      env: { ...process.env, AR_DATABASE_URL: live.url },
      stdio: "ignore",
    });
    const closed = new Promise((resolve) => child.on("close", (_code, by) => resolve(by)));
    await vi.waitFor(async () => expect((await sessions()).some(when)).toBe(true), { timeout: 30_000 });
    child.kill(signal);
    expect(await closed).toBe(signal);
    // The killed command's session at the server ends by itself: only then is it settled what it left.
    await vi.waitFor(async () => expect(await sessions()).toEqual([]), { timeout: 20_000 });
  };

  it("a restore killed half-way leaves the data as it was, and the next one works and clears up", async () => {
    const { live, from, restore } = await twoWithBackup("killed");
    const before = await stateOf(live);
    // The old tables are dropped and half of the new ones made: psql waits for the rest when the command is killed.
    await withTool("pg_restore", `${LOADING} REAL "$@" | head -c 200000; exec sleep 5`, () =>
      killedWhen(live, from, "SIGKILL", ({ state }) => state === "idle in transaction"),
    );
    const after = await stateOf(live);
    expect(after.shape).toEqual(before.shape);
    expect(after.names).toEqual(before.names);
    // The live key is the old one; the copy the killed command had made lies beside it under a name of its own.
    expect(after.keys[0]).toEqual(before.keys[0]);
    expect(after.keys.map(([name]) => name)[1]).toMatch(/^signing-key\.json\.restoring-/);
    writeFileSync(join(live.keyDir, "signing-key.json.restoring-notes.txt"), "the operator's own");
    await restore();
    expect(await live.names()).toEqual([{ name: "other data" }]);
    expect(readdirSync(live.keyDir).sort()).toEqual([SIGNING_KEY_FILE, "signing-key.json.restoring-notes.txt"]);
    expect(readFileSync(join(live.keyDir, SIGNING_KEY_FILE), "utf8")).toBe("key of other data");
  });

  it("a restore killed at its last statement is not kept", async () => {
    const { live, from } = await twoWithBackup("last");
    const before = await stateOf(live);
    // pg_restore has ended well; the server still works on what it wrote, as on the last index of a large database.
    await withTool("pg_restore", `${LOADING} REAL "$@" && echo "SELECT pg_sleep(3);"`, () =>
      killedWhen(live, from, "SIGTERM", ({ query }) => query.includes("pg_sleep(3)")),
    );
    const after = await stateOf(live);
    expect({ ...after, keys: after.keys.slice(0, 1) }).toEqual(before);
  });

  it("says that the backup may be in when the answer to the COMMIT is lost, and a second run settles it", async () => {
    const { live, restore } = await twoWithBackup("answer");
    // Commits, and then says nothing of it.
    await withTool("psql", `${LOADING} REAL "$@" | grep --line-buffered -v committed; echo "lost" >&2; exit 2`, () =>
      expect(restore()).rejects.toThrow(/may already hold the backup.* run the same restore again/),
    );
    expect(readdirSync(live.keyDir)).toEqual([SIGNING_KEY_FILE]);
    await restore();
    expect(await stateOf(live)).toMatchObject({
      names: [{ name: "other data" }],
      keys: [[SIGNING_KEY_FILE, "key of other data"]],
    });
  });

  it("refuses before it changes anything when something other than a file has a key's name", async () => {
    const { live, restore } = await twoWithBackup("folder");
    rmSync(join(live.keyDir, SIGNING_KEY_FILE));
    mkdirSync(join(live.keyDir, SIGNING_KEY_FILE));
    await expect(restore()).rejects.toThrow(/signing-key\.json in the key directory is not a file/);
    expect(await live.names()).toEqual([{ name: "live data" }]);
    expect(readdirSync(live.keyDir)).toEqual([SIGNING_KEY_FILE]);
  });

  it("replaces every kind of object a later version may add to the schema, and nothing outside it", async () => {
    const { live, other, from } = await twoWithBackup("kinds");
    const kinds = (mark: string) => `
      CREATE TYPE own_state AS ENUM ('${mark}'); CREATE DOMAIN own_text AS text; CREATE SEQUENCE own_numbers;
      CREATE TYPE own_pair AS (a int, b own_state); CREATE TYPE own_span AS RANGE (subtype = int4);
      CREATE VIEW own_now AS SELECT '${mark}' AS mark; CREATE MATERIALIZED VIEW own_then AS SELECT '${mark}' AS mark;
      CREATE TABLE "own Things" (s own_state, n int DEFAULT nextval('own_numbers'));
      CREATE FUNCTION own_twice(own_state) RETURNS own_state LANGUAGE sql AS 'SELECT $1';
      CREATE PROCEDURE own_work() LANGUAGE sql AS 'SELECT 1';
      CREATE AGGREGATE own_sum (int) (SFUNC = int4pl, STYPE = int4);
      CREATE SCHEMA monitoring; CREATE TABLE monitoring.seen AS SELECT '${mark}' AS mark;`;
    await live.query(kinds("live"));
    await other.query(kinds("other"));
    const withKinds = `${from}-kinds`;
    backupServer({ url: other.url, keyDir: other.keyDir, to: withKinds });
    await restoreServer({ url: live.url, keyDir: live.keyDir, from: withKinds, force: true });
    const marks = `SELECT (SELECT mark FROM own_now) AS view, (SELECT mark FROM own_then) AS stored,
      (enum_range(NULL::own_state))[1]::text AS state, (SELECT mark FROM monitoring.seen) AS outside`;
    expect(await live.query(marks)).toEqual([{ view: "other", stored: "other", state: "other", outside: "live" }]);
    // A backup from before all of them brings the database back to that.
    await restoreServer({ url: live.url, keyDir: live.keyDir, from, force: true });
    expect(await live.query("SELECT typname FROM pg_type WHERE typname LIKE 'own%'")).toEqual([]);
    expect(await live.query("SELECT relname FROM pg_class WHERE relname LIKE 'own%'")).toEqual([]);
    expect(await live.query("SELECT proname FROM pg_proc WHERE proname LIKE 'own%'")).toEqual([]);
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
    // Rails and others name their table of migrations as we do.
    await client.query("CREATE TABLE invoices (id int); INSERT INTO invoices VALUES (1)");
    await client.query("CREATE TABLE schema_migrations (version varchar PRIMARY KEY, checksum text)");
    await client.query("INSERT INTO schema_migrations VALUES ('20260101000000')");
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
