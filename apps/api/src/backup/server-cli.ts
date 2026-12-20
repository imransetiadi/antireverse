// `npm run data:backup-server -- --to <dir> --key-dir <dir>` and
// `npm run data:restore-server -- --from <dir> --key-dir <dir> [--force]` (slice 28c). The database is the one
// AR_DATABASE_URL names; the key directory is the API's data directory's parent (where the key files lie).
// The URL is read from the environment only. Output: names, counts, sizes; never a URL or a key.
import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { backupServer, restoreServer } from "./server-backup.ts";

const USAGE = `npm run data:backup-server -- --to <directory> --key-dir <directory>
npm run data:restore-server -- --from <directory> --key-dir <directory> [--force]

Backs up, or restores, the PostgreSQL database named by AR_DATABASE_URL, with the key files in --key-dir (the folder
that holds signing-key.json and its siblings: the parent of AR_DATA_DIR). Needs pg_dump, pg_restore and psql (version
of the same major version as the server: a dump of a newer pg_dump may not restore on an older server) on PATH. restore goes into an empty database; --force replaces tables and key files that exist.
Exit: 0 done · 1 refused or failed · 2 usage.`;

export function runServerBackupCli(
  argv: readonly string[],
  io: { env: Record<string, string | undefined>; cwd: string; print(line: string): void; error(line: string): void },
): number {
  const [command, ...rest] = argv;
  if (command === "--help" || command === "-h" || command === undefined) {
    io.print(USAGE);
    return command === undefined ? 2 : 0;
  }
  if (command !== "backup" && command !== "restore") {
    io.error(`Unknown command ${command}.\n${USAGE}`);
    return 2;
  }
  const place = command === "backup" ? "--to" : "--from";
  const values: Record<string, string> = {};
  let force = false;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg === "--force" && command === "restore") force = true;
    else if (arg === place || arg === "--key-dir") {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) {
        io.error(`${arg} needs a directory.`);
        return 2;
      }
      values[arg] = value;
    } else {
      io.error(`Unknown option ${arg} for ${command}.`);
      return 2;
    }
  }
  const where = values[place];
  const keyDir = values["--key-dir"];
  const url = io.env.AR_DATABASE_URL;
  if (where === undefined || keyDir === undefined) {
    io.error(`${command} needs ${place} <directory> and --key-dir <directory>.`);
    return 2;
  }
  if (!url) {
    io.error("AR_DATABASE_URL is not set.");
    return 2;
  }
  try {
    const dirs = { keyDir: resolve(io.cwd, keyDir) };
    if (command === "backup") {
      const result = backupServer({ url, ...dirs, to: resolve(io.cwd, where) });
      io.print(
        `Backed up to ${resolve(io.cwd, where)}: ${result.bytes} bytes. Key files: ${result.keys.join(", ") || "none"}.`,
      );
    } else {
      const result = restoreServer({ url, ...dirs, from: resolve(io.cwd, where), force });
      io.print(
        `Restored ${resolve(io.cwd, where)}: ${result.bytes} bytes. Key files: ${result.keys.join(", ") || "none"}.`,
      );
    }
    return 0;
  } catch (error) {
    io.error(`${command} failed: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

function isMain(): boolean {
  try {
    return (
      process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
}

if (isMain()) {
  process.exitCode = runServerBackupCli(process.argv.slice(2), {
    env: process.env,
    cwd: process.env.INIT_CWD || process.cwd(),
    print: (line) => process.stdout.write(`${line}\n`),
    error: (line) => process.stderr.write(`${line}\n`),
  });
}
