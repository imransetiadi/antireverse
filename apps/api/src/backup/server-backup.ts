// Slice 28c: backup and restore of a PostgreSQL server database, with the key files that sign what it holds.
// The data of a server lives in the server, so the copy is `pg_dump` (custom format); the key files (key-files.ts) are
// copied beside it, as the PGlite backup does. A manifest records the size and SHA-256 of every file, and a restore
// verifies them before it touches anything.
//
// Slice 30d: a restore is one transaction of PostgreSQL. `pg_restore` writes the dump as SQL into a pipe, `psql` runs
// it after dropping what the schema `public` held, and the COMMIT is sent only once `pg_restore` has ended well and
// `psql` has done all of it. Whatever fails or is killed before that, the server rolls back by itself and the old data
// is whole. (`pg_restore --clean` did it step by step: over a database upgraded since the backup it failed, with
// tables and policies already dropped.) The key files follow the COMMIT at once, by renames. A command killed in that
// instant leaves the backup's data with the old keys; the same restore once more settles it.
//
// Backup and restore are of the schema `public`, where all of Airverse's lies: what an administrator has beside it (an
// extension, another schema, default rights) is neither copied nor touched.
//
// The connection comes from a URL that is never put on a command line (a command line is visible to other users of the
// machine): it is split into libpq's PG* environment variables for the child. Nothing here prints a URL or a key.
// A server operator may prefer the provider's own snapshots; this is the portable, tested path.
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { MAKE_ROLE_ONCE, mayNotCreateRole, ROLE_WITHIN_REACH } from "../db/request-role.ts";
import { KEY_FILES, SIGNING_KEY_FILE } from "../key-files.ts";

export const SERVER_MANIFEST_FILE = "manifest.json";
const DUMP = "db.dump";
const KEYS = "keys";
const DAY_MS = 86_400_000;
/** `--keep` never leaves fewer: a clock that jumps ahead makes every backup old at once. */
const ALWAYS_KEPT = 3;

export class ServerBackupError extends Error {}

interface ServerManifest {
  format: 2;
  kind: "postgres-server";
  created_at: string;
  files: { path: string; bytes: number; sha256: string }[];
}

export interface ServerBackupResult {
  bytes: number;
  keys: string[];
}

/** libpq's environment for a postgres:// URL. Throws without repeating the URL. */
export function libpqEnvironment(url: string): Record<string, string> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new ServerBackupError("the database URL is not a URL");
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new ServerBackupError("the database URL must be a postgres:// or postgresql:// URL");
  }
  const env: Record<string, string> = {};
  if (parsed.hostname) env.PGHOST = decodeURIComponent(parsed.hostname);
  if (parsed.port) env.PGPORT = parsed.port;
  if (parsed.username) env.PGUSER = decodeURIComponent(parsed.username);
  if (parsed.password) env.PGPASSWORD = decodeURIComponent(parsed.password);
  const database = decodeURIComponent(parsed.pathname.replace(/^\//, ""));
  if (database) env.PGDATABASE = database;
  const sslmode = parsed.searchParams.get("sslmode");
  if (sslmode) env.PGSSLMODE = sslmode;
  return env;
}

const childEnvironment = (url?: string) => ({
  PATH: process.env.PATH ?? "",
  ...(url === undefined ? {} : libpqEnvironment(url)),
});

// The tool's message may name the host or user, never the password (libpq does not print it).
const failed = (command: string, stderr: string): ServerBackupError =>
  new ServerBackupError(`${command} failed: ${stderr.trim().split("\n").slice(-3).join(" ")}`);

function run(command: string, args: string[], url?: string): string {
  const result = spawnSync(command, args, { env: childEnvironment(url), encoding: "utf8", maxBuffer: 1 << 26 });
  if (result.error) throw new ServerBackupError(`${command} could not run: ${result.error.message}`);
  if (result.status !== 0) throw failed(command, String(result.stderr));
  return String(result.stdout);
}

const ask = (url: string, sql: string): string =>
  run("psql", ["--no-psqlrc", "--tuples-only", "--no-align", "--command", sql], url).trim();

/** Piece by piece: a dump may be larger than the memory, and than the 2 GiB that Node reads at once. */
function sha256(path: string): string {
  const hash = createHash("sha256");
  const piece = Buffer.allocUnsafe(1 << 20);
  const file = openSync(path, "r");
  try {
    for (let read = readSync(file, piece); read > 0; read = readSync(file, piece)) hash.update(piece.subarray(0, read));
  } finally {
    closeSync(file);
  }
  return hash.digest("hex");
}

const unique = (): string => `${process.pid}-${randomBytes(4).toString("hex")}`;

/** The folder of a backup taken at `at`: UTC, so the names sort by age wherever the machine stands. */
export const backupName = (at: Date): string =>
  `airverse-${at
    .toISOString()
    .replace(/\.\d+Z$/, "Z")
    .replace(/[-:]/g, "")}`;
const BACKUP_NAME = /^airverse-\d{8}T\d{6}Z$/;

/**
 * Dumps the database and copies the key files into the new directory `to`. An interrupted backup leaves a
 * `<to>.partial-…` directory, never a `to` that looks complete; a failed one leaves nothing.
 */
export function backupServer(options: {
  url: string;
  keyDir: string;
  to: string;
  now?: () => Date;
}): ServerBackupResult {
  const { url, keyDir, to } = options;
  if (existsSync(to)) throw new ServerBackupError(`${to} exists: a backup goes to a directory that does not exist yet`);
  // The API makes this file at its first start: a folder without it is the wrong one, and a backup without it would
  // bring the data back under a new identity, which no Shield trusts.
  if (!existsSync(join(keyDir, SIGNING_KEY_FILE))) {
    throw new ServerBackupError(
      `${keyDir} holds no ${SIGNING_KEY_FILE}: the key directory is the parent of the API's AR_DATA_DIR`,
    );
  }
  const partial = `${to}.partial-${unique()}`;
  try {
    mkdirSync(join(partial, KEYS), { recursive: true, mode: 0o700 });
    run("pg_dump", ["--format=custom", "--no-owner", "--schema=public", "--file", join(partial, DUMP)], url);
    chmodSync(join(partial, DUMP), 0o600);
    run("pg_restore", ["--list", join(partial, DUMP)]); // the dump reads back
    const files = [DUMP];
    const keys: string[] = [];
    for (const name of KEY_FILES) {
      const source = join(keyDir, name);
      if (!existsSync(source)) continue;
      copyPrivate(source, join(partial, KEYS, name));
      keys.push(name);
      files.push(`${KEYS}/${name}`);
    }
    const manifest: ServerManifest = {
      format: 2,
      kind: "postgres-server",
      created_at: (options.now?.() ?? new Date()).toISOString(),
      files: files.map((path) => ({
        path,
        bytes: statSync(join(partial, path)).size,
        sha256: sha256(join(partial, path)),
      })),
    };
    writeFileSync(join(partial, SERVER_MANIFEST_FILE), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
    renameSync(partial, to);
    return { bytes: manifest.files.reduce((sum, file) => sum + file.bytes, 0), keys };
  } catch (error) {
    // Made by this call, under a name no earlier run can have used.
    rmSync(partial, { recursive: true, force: true });
    throw error;
  }
}

function copyPrivate(source: string, target: string): void {
  copyFileSync(source, target);
  chmodSync(target, 0o600);
}

interface OldBackupOptions {
  into: string;
  days: number;
  /** The name of the backup just made: only backups of the same installation (the same signing key) are its older ones. */
  just: string;
  now?: Date;
}

/**
 * Removes the backups in `into` that are older than `days`, and answers their names. Only this command's own complete
 * backups of the same installation count: a real directory with the name `--into` gives, and a manifest of the same
 * time with the same signing key. The newest three always stay.
 */
export function removeOldBackups({ into, days, just, now = new Date() }: OldBackupOptions): string[] {
  const identity = signingKeyOf(join(into, just));
  const own = readdirSync(into, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && BACKUP_NAME.test(entry.name))
    .flatMap(({ name }) => {
      const at = madeAt(join(into, name));
      const ours = at !== null && backupName(at) === name && signingKeyOf(join(into, name)) === identity;
      return ours ? [{ name, at }] : [];
    })
    .sort((a, b) => a.at.getTime() - b.at.getTime());
  const old = own.slice(0, -ALWAYS_KEPT).filter(({ at }) => now.getTime() - at.getTime() > days * DAY_MS);
  for (const { name } of old) rmSync(join(into, name), { recursive: true });
  return old.map(({ name }) => name).sort();
}

/** The SHA-256 of a backup's signing key, from its manifest. */
const signingKeyOf = (directory: string): string | undefined =>
  readManifest(directory).files.find((file) => file?.path === `${KEYS}/${SIGNING_KEY_FILE}`)?.sha256;

/** What killed backups left in `into`: folders without a manifest's word for them, perhaps with keys in them. */
export const interruptedBackups = (into: string): string[] =>
  readdirSync(into)
    .filter((name) => /^airverse-\d{8}T\d{6}Z\.partial-\d+-[0-9a-f]+$/.test(name))
    .sort();

/** When a complete backup was made; null for anything else. */
function madeAt(directory: string): Date | null {
  try {
    const at = new Date(readManifest(directory).created_at);
    return Number.isNaN(at.getTime()) ? null : at;
  } catch {
    return null;
  }
}

function readManifest(from: string): ServerManifest {
  let manifest: ServerManifest;
  try {
    manifest = JSON.parse(readFileSync(join(from, SERVER_MANIFEST_FILE), "utf8")) as ServerManifest;
  } catch {
    throw new ServerBackupError(`${from} holds no readable ${SERVER_MANIFEST_FILE}`);
  }
  if (manifest?.format !== 2 || manifest.kind !== "postgres-server" || !Array.isArray(manifest.files)) {
    throw new ServerBackupError("this is not a PostgreSQL server backup");
  }
  return manifest;
}

function verified(from: string): ServerManifest {
  const manifest = readManifest(from);
  const listed = new Set(manifest.files.map((file) => file.path));
  if (!listed.has(DUMP)) throw new ServerBackupError("the manifest names no dump");
  const known = new Set([DUMP, ...KEY_FILES.map((name) => `${KEYS}/${name}`)]);
  for (const file of manifest.files) {
    if (!known.has(file.path)) {
      throw new ServerBackupError(`the manifest names a file that does not belong in a backup: ${file.path}`);
    }
    const path = join(from, file.path);
    if (!existsSync(path) || statSync(path).size !== file.bytes || sha256(path) !== file.sha256) {
      throw new ServerBackupError(`${file.path} does not match the manifest`);
    }
  }
  for (const name of existsSync(join(from, KEYS)) ? readdirSync(join(from, KEYS)) : []) {
    if (!listed.has(`${KEYS}/${name}`)) throw new ServerBackupError(`keys/${name} is not in the manifest`);
  }
  return manifest;
}

const TABLES = "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'";
/** Two steps: others name a table so too, with columns of their own (Rails, for one). */
const HAS_MIGRATIONS = `SELECT count(*) = 2 FROM pg_catalog.pg_attribute
  WHERE attrelid = pg_catalog.to_regclass('public.schema_migrations') AND attname IN ('version', 'checksum')`;
const FIRST_IS_OURS = "SELECT EXISTS (SELECT FROM public.schema_migrations WHERE version = '0001_init.sql')";
/** A user sees the sessions of its own user, which is the API's. The server ends a closed one a moment later. */
const OTHERS = `SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = current_database()
  AND usename = current_user AND backend_type = 'client backend' AND pid <> pg_backend_pid()`;

function refuseWhileInUse(url: string): void {
  for (let attempt = 0; ask(url, OTHERS) !== "0"; attempt++) {
    if (attempt === 5) {
      throw new ServerBackupError(
        "another connection of the same user is open on this database: stop the API, and whatever else uses the database, before a restore",
      );
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
  }
}

const RELATIONS = [
  ["TABLE", "'r', 'p'"],
  ["MATERIALIZED VIEW", "'m'"],
  ["VIEW", "'v'"],
  ["SEQUENCE", "'S'"],
] as const;
/** Not part of an extension, nor of another object (the constructors of a range type). */
const onItsOwn = (catalog: string, alias: string) =>
  `NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
      WHERE d.classid = 'pg_catalog.${catalog}'::regclass AND d.objid = ${alias}.oid AND d.deptype IN ('e', 'i'))`;
/** Names are read before the first drop of a kind: one drop may take others with it. */
const dropAll = (what: string, name: string, from: string) =>
  `FOREACH item IN ARRAY (SELECT coalesce(array_agg(${name}), '{}') FROM ${from})
  LOOP EXECUTE 'DROP ${what} IF EXISTS public.' || item || ' CASCADE'; END LOOP;`;
/**
 * Drops the tables, views, sequences, functions and types of `public` (an extension's own stay), with what hangs on
 * them. A lock that somebody holds is waited for half a minute, not for ever. A kind it does not know makes the restore
 * fail at "already exists", and roll back.
 */
const CLEAR = `SET LOCAL client_min_messages = warning;
SET LOCAL lock_timeout = '30s';
DO $clear$ DECLARE item text; BEGIN
  ${RELATIONS.map(([what, kinds]) =>
    dropAll(
      what,
      "format('%I', c.relname)",
      `pg_catalog.pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN (${kinds})
      AND ${onItsOwn("pg_class", "c")}`,
    ),
  ).join("\n  ")}
  ${dropAll(
    "ROUTINE",
    "format('%I(%s)', p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid))",
    `pg_catalog.pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND ${onItsOwn("pg_proc", "p")}`,
  )}
  ${dropAll(
    "TYPE",
    "format('%I', t.typname)",
    `pg_catalog.pg_type t WHERE t.typnamespace = 'public'::regnamespace AND (t.typtype IN ('e', 'd', 'r')
      OR t.typrelid IN (SELECT c.oid FROM pg_catalog.pg_class c WHERE c.relkind = 'c'))
      AND ${onItsOwn("pg_type", "t")}`,
  )}
END $clear$;
`;

/**
 * The dump's table of contents without what is not Airverse's: `--schema` leaves out extensions, large objects (which
 * would bring a COMMIT of their own) and other schemas, also from a backup that holds them, but not an administrator's
 * default rights, which an ordinary user may not set.
 */
function contentsOf(dump: string): string {
  return run("pg_restore", ["--list", "--schema=public", dump])
    .split("\n")
    .filter((line) => !/^\d+; \d+ \d+ DEFAULT ACL /.test(line))
    .join("\n");
}

const LOADED = "airverse: loaded";
const COMMITTED = "airverse: committed";

/** Runs the dump on the database as one transaction, after `CLEAR` when `replace`. */
async function load(dump: string, url: string, replace: boolean): Promise<void> {
  const scratch = mkdtempSync(join(tmpdir(), "airverse-restore-"));
  try {
    const contents = join(scratch, "contents");
    writeFileSync(contents, contentsOf(dump));
    const reader = spawn("pg_restore", ["--no-owner", "--schema=public", `--use-list=${contents}`, "--file=-", dump], {
      env: childEnvironment(),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const writer = spawn(
      "psql",
      ["--no-psqlrc", "--quiet", "--set=ON_ERROR_STOP=1", "--output=/dev/null", "--file=-"],
      {
        env: childEnvironment(url),
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    const read = ended("pg_restore", reader);
    const written = ended("psql", writer);
    const says = heard(writer.stdout);
    // Its exit says why it stopped reading; nobody reads pg_restore from then on.
    writer.stdin.on("error", () => {});
    let refused = false;
    void written.then(() => {
      refused = true;
      reader.kill();
      reader.stdout.destroy();
    });
    writer.stdin.write(`BEGIN;\n${replace ? CLEAR : ""}`);
    reader.stdout.pipe(writer.stdin, { end: false });
    const readError = await read;
    // Who ended first says why: psql of a statement that the server refused, pg_restore of a dump that breaks off. Of the
    // half row that this leaves, psql complains as well.
    const brokeOff = refused ? null : readError;
    if (readError === null) writer.stdin.write(`\n\\echo ${LOADED}\n`);
    // Without a COMMIT, the end of the input is the end of the connection, and the server rolls back.
    else writer.stdin.end();
    if (readError !== null || !(await Promise.race([says(LOADED), written.then(() => false)]))) {
      const writeError = await written;
      throw brokeOff ?? writeError ?? readError ?? new ServerBackupError("psql ended before it had loaded the backup");
    }
    writer.stdin.end(`COMMIT;\n\\echo ${COMMITTED}\n`);
    const writeError = await written;
    if (!(await says(COMMITTED))) {
      throw new ServerBackupError(
        `the connection ended while the database committed (${writeError?.message ?? "psql ended"}). It may already hold the backup's data, with the old key files: run the same restore again (with force)`,
      );
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/** Resolves when the child has ended and its output is read: null, or what went wrong. */
function ended(command: string, child: ReturnType<typeof spawn>): Promise<ServerBackupError | null> {
  let stderr = "";
  child.stderr?.setEncoding("utf8").on("data", (text: string) => {
    stderr = (stderr + text).slice(-4_000);
  });
  return new Promise((resolve) => {
    child.on("error", (error) => resolve(new ServerBackupError(`${command} could not run: ${error.message}`)));
    child.on("close", (code) => resolve(code === 0 ? null : failed(command, stderr)));
  });
}

/** Listens to a stream; the answer tells whether a line came, as soon as it came or once the stream has ended. */
function heard(stream: Readable): (line: string) => Promise<boolean> {
  let text = "";
  let over = false;
  const waiting = new Set<() => void>();
  const wake = () => {
    for (const check of waiting) check();
  };
  stream.setEncoding("utf8").on("data", (more: string) => {
    text += more;
    wake();
  });
  stream.on("close", () => {
    over = true;
    wake();
  });
  return (line) =>
    new Promise((resolve) => {
      const check = () => {
        const came = text.split("\n").includes(line);
        if (!came && !over) return;
        waiting.delete(check);
        resolve(came);
      };
      waiting.add(check);
      check();
    });
}

const LEFT_BY_A_RESTORE = new RegExp(
  `^(${KEY_FILES.map((name) => name.replaceAll(".", "\\.")).join("|")})\\.restoring-\\d+-[0-9a-f]+$`,
);

/**
 * Restores into the database the URL names. It must hold no tables unless `force`: then everything in the schema
 * `public` of Airverse's database is replaced, whatever version wrote it. Key files already in `keyDir` are kept
 * unless `force`: a restore never silently replaces a key. Until the COMMIT nothing has changed: a restore that fails
 * before it leaves data and keys as they were, and one that fails at it or after it says so.
 */
export async function restoreServer(options: {
  url: string;
  keyDir: string;
  from: string;
  force?: boolean;
}): Promise<ServerBackupResult> {
  const { url, keyDir, from } = options;
  const manifest = verified(from);
  const occupied = ask(url, TABLES) !== "0";
  if (occupied && !options.force) {
    throw new ServerBackupError(
      "the database already holds tables: restore into an empty database, or pass force to replace them",
    );
  }
  if (occupied && (ask(url, HAS_MIGRATIONS) !== "t" || ask(url, FIRST_IS_OURS) !== "t")) {
    throw new ServerBackupError(
      "the database holds tables, and not Airverse's: force does not replace those, restore into an empty database",
    );
  }
  const keys = manifest.files
    .filter((file) => file.path.startsWith(`${KEYS}/`))
    .map((file) => file.path.slice(KEYS.length + 1));
  for (const name of keys) {
    const there = statSync(join(keyDir, name), { throwIfNoEntry: false });
    if (there !== undefined && !options.force) {
      throw new ServerBackupError(`${name} exists in the key directory: pass force to replace it`);
    }
    if (there !== undefined && !there.isFile()) {
      throw new ServerBackupError(`${name} in the key directory is not a file`);
    }
  }
  refuseWhileInUse(url);
  // Roles belong to the server, not to a dump: the request role must exist before the grants in the dump apply.
  if (ask(url, ROLE_WITHIN_REACH) !== "t") {
    throw new ServerBackupError(mayNotCreateRole(libpqEnvironment(url).PGUSER ?? "<user>"));
  }
  run("psql", ["--no-psqlrc", "--command", MAKE_ROLE_ONCE], url);

  // The keys are written beside their places first: what cannot be written is found before the database changes.
  const suffix = `.restoring-${unique()}`;
  const made = mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  try {
    for (const name of keys) copyPrivate(join(from, KEYS, name), join(keyDir, name + suffix));
    await load(join(from, DUMP), url, occupied);
  } catch (error) {
    for (const name of keys) rmSync(join(keyDir, name + suffix), { force: true });
    if (made !== undefined) rmdirSync(keyDir);
    throw error;
  }
  try {
    for (const name of keys) renameSync(join(keyDir, name + suffix), join(keyDir, name));
    // Copies of keys that a killed restore left: this one has settled what they were for.
    for (const name of readdirSync(keyDir)) if (LEFT_BY_A_RESTORE.test(name)) rmSync(join(keyDir, name));
  } catch (error) {
    throw new ServerBackupError(
      `the database holds the backup's data now, but its key files could not all be put in place: ${error instanceof Error ? error.message : String(error)}. Run the same restore again (with force)`,
    );
  }
  return { bytes: manifest.files.reduce((sum, file) => sum + file.bytes, 0), keys };
}
