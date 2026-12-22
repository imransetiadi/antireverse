// Slice 28c: backup and restore of a PostgreSQL server database, with the key files that sign what it holds.
// The data of a server lives in the server, so the copy is `pg_dump` (custom format) and the restore is `pg_restore`;
// the key files (key-files.ts) are copied beside it, as the PGlite backup does. A manifest records the size and
// SHA-256 of every file, and a restore verifies them before it touches anything.
//
// The connection comes from a URL that is never put on a command line (a command line is visible to other users of the
// machine): it is split into libpq's PG* environment variables for the child. Nothing here prints a URL or a key.
// A server operator may prefer the provider's own snapshots; this is the portable, tested path.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { MAKE_ROLE_ONCE, mayNotCreateRole, ROLE_WITHIN_REACH } from "../db/request-role.ts";
import { KEY_FILES } from "../key-files.ts";

export const SERVER_MANIFEST_FILE = "manifest.json";
const DUMP = "db.dump";
const KEYS = "keys";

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

function run(command: string, args: string[], url: string, input?: string): string {
  const result = spawnSync(command, args, {
    env: { PATH: process.env.PATH ?? "", ...libpqEnvironment(url) },
    encoding: "utf8",
    ...(input === undefined ? {} : { input }),
  });
  if (result.error) throw new ServerBackupError(`${command} could not run: ${result.error.message}`);
  if (result.status !== 0) {
    // The tool's message may name the host or user, never the password (libpq does not print it).
    throw new ServerBackupError(`${command} failed: ${String(result.stderr).trim().split("\n").slice(-3).join(" ")}`);
  }
  return String(result.stdout);
}

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function backupServer(options: {
  url: string;
  keyDir: string;
  to: string;
  now?: () => Date;
}): ServerBackupResult {
  const { url, keyDir, to } = options;
  if (existsSync(to)) throw new ServerBackupError(`${to} exists: a backup goes to a directory that does not exist yet`);
  mkdirSync(join(to, KEYS), { recursive: true, mode: 0o700 });
  run("pg_dump", ["--format=custom", "--no-owner", "--file", join(to, DUMP)], url);
  run("pg_restore", ["--list", join(to, DUMP)], url); // the dump reads back
  const files = [DUMP];
  const keys: string[] = [];
  for (const name of KEY_FILES) {
    const source = join(keyDir, name);
    if (!existsSync(source)) continue;
    copyFileSync(source, join(to, KEYS, name), 0);
    keys.push(name);
    files.push(`${KEYS}/${name}`);
  }
  const manifest: ServerManifest = {
    format: 2,
    kind: "postgres-server",
    created_at: (options.now?.() ?? new Date()).toISOString(),
    files: files.map((path) => ({ path, bytes: statSync(join(to, path)).size, sha256: sha256(join(to, path)) })),
  };
  writeFileSync(join(to, SERVER_MANIFEST_FILE), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
  return { bytes: manifest.files.reduce((sum, file) => sum + file.bytes, 0), keys };
}

function verified(from: string): ServerManifest {
  let manifest: ServerManifest;
  try {
    manifest = JSON.parse(readFileSync(join(from, SERVER_MANIFEST_FILE), "utf8")) as ServerManifest;
  } catch {
    throw new ServerBackupError(`${from} holds no readable ${SERVER_MANIFEST_FILE}`);
  }
  if (manifest.format !== 2 || manifest.kind !== "postgres-server") {
    throw new ServerBackupError("this is not a PostgreSQL server backup");
  }
  const listed = new Set(manifest.files.map((file) => file.path));
  if (!listed.has(DUMP)) throw new ServerBackupError("the manifest names no dump");
  for (const file of manifest.files) {
    if (file.path.includes("..") || (file.path !== DUMP && !file.path.startsWith(`${KEYS}/`))) {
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

/**
 * Restores into the database the URL names. It must hold no tables of ours unless `force` (then they are dropped
 * first). Key files already in `keyDir` are kept unless `force`: a restore never silently replaces a key.
 */
export function restoreServer(options: {
  url: string;
  keyDir: string;
  from: string;
  force?: boolean;
}): ServerBackupResult {
  const { url, keyDir, from } = options;
  const manifest = verified(from);
  const existing = run(
    "psql",
    [
      "--no-psqlrc",
      "--tuples-only",
      "--no-align",
      "--command",
      "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'",
    ],
    url,
  ).trim();
  if (existing !== "0" && !options.force) {
    throw new ServerBackupError(
      "the database already holds tables: restore into an empty database, or pass force to replace them",
    );
  }
  const keys = manifest.files
    .filter((file) => file.path.startsWith(`${KEYS}/`))
    .map((file) => file.path.slice(KEYS.length + 1));
  for (const name of keys) {
    if (existsSync(join(keyDir, name)) && !options.force) {
      throw new ServerBackupError(`${name} exists in the key directory: pass force to replace it`);
    }
  }
  // Roles belong to the server, not to a dump: the request role must exist before the grants in the dump apply.
  const reach = run("psql", ["--no-psqlrc", "--tuples-only", "--no-align", "--command", ROLE_WITHIN_REACH], url).trim();
  if (reach !== "t") throw new ServerBackupError(mayNotCreateRole(libpqEnvironment(url).PGUSER ?? "<user>"));
  run("psql", ["--no-psqlrc", "--command", MAKE_ROLE_ONCE], url);
  run(
    "pg_restore",
    [
      "--no-owner",
      "--exit-on-error",
      "--dbname",
      libpqEnvironment(url).PGDATABASE ?? "",
      ...(existing !== "0" ? ["--clean", "--if-exists"] : []),
      join(from, DUMP),
    ],
    url,
  );
  mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  for (const name of keys) copyFileSync(join(from, KEYS, name), join(keyDir, name), 0);
  return { bytes: manifest.files.reduce((sum, file) => sum + file.bytes, 0), keys };
}
