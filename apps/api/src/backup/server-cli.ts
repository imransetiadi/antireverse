// `npm run data:backup-server -- (--to <dir> | --into <dir> [--keep <days>]) --key-dir <dir>` and
// `npm run data:restore-server -- --from <dir> --key-dir <dir> [--force]` (slice 28c). The database is the one
// AR_DATABASE_URL names; the key directory is the API's data directory's parent (where the key files lie).
// The URL is read from the environment only. Output: names, counts, sizes; never a URL or a key.
// In the package (deploy/compose.yml, slice 30d) the services `backup` and `restore` run the same commands.
import { mkdirSync, realpathSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { backupName, backupServer, interruptedBackups, removeOldBackups, restoreServer } from "./server-backup.ts";

const USAGE = `npm run data:backup-server -- --to <directory> --key-dir <directory>
npm run data:backup-server -- --into <directory> [--keep <days>] --key-dir <directory>
npm run data:restore-server -- --from <directory> --key-dir <directory> [--force]

Backs up, or restores, the PostgreSQL database named by AR_DATABASE_URL, with the key files in --key-dir (the folder
that holds signing-key.json and its siblings: the parent of AR_DATA_DIR). Needs pg_dump, pg_restore and psql of the
same major version as the server on PATH (a dump of a newer pg_dump may not restore on an older server).
backup: --to names a new directory. --into makes one in it, named by the time (UTC); --keep then removes this command's
own complete backups of this installation in it that are older than so many days, never the newest three.
restore: stop the API first. It goes into an empty database; --force replaces what the schema public of Airverse's
database and the key directory hold. It is one transaction: a restore that fails leaves everything as it was.
Exit: 0 done · 1 refused or failed · 2 usage.`;

/** A usage error: said as it is, exit code 2. */
class Usage extends Error {}

interface Arguments {
  values: Record<string, string>;
  force: boolean;
}

function readArguments(command: "backup" | "restore", rest: readonly string[]): Arguments {
  const named = command === "backup" ? ["--to", "--into", "--keep", "--key-dir"] : ["--from", "--key-dir"];
  const values: Record<string, string> = {};
  let force = false;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg === "--force" && command === "restore") force = true;
    else if (named.includes(arg)) {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) {
        throw new Usage(`${arg} needs a ${arg === "--keep" ? "number of days" : "directory"}.`);
      }
      values[arg] = value;
    } else throw new Usage(`Unknown option ${arg} for ${command}.`);
  }
  const place = command === "backup" ? "--to <directory> or --into" : "--from";
  const where = command === "backup" ? (values["--to"] ?? values["--into"]) : values["--from"];
  if (where === undefined || values["--key-dir"] === undefined) {
    throw new Usage(`${command} needs ${place} <directory> and --key-dir <directory>.`);
  }
  if (values["--to"] !== undefined && values["--into"] !== undefined) throw new Usage("--to or --into, not both.");
  if (values["--keep"] !== undefined) {
    if (values["--into"] === undefined) throw new Usage("--keep goes with --into.");
    if (!/^[1-9]\d{0,4}$/.test(values["--keep"])) throw new Usage("--keep needs a whole number of days, 1 or more.");
  }
  return { values, force };
}

export async function runServerBackupCli(
  argv: readonly string[],
  io: { env: Record<string, string | undefined>; cwd: string; print(line: string): void; error(line: string): void },
): Promise<number> {
  const [command, ...rest] = argv;
  if (command === "--help" || command === "-h" || command === undefined) {
    io.print(USAGE);
    return command === undefined ? 2 : 0;
  }
  if (command !== "backup" && command !== "restore") {
    io.error(`Unknown command ${command}.\n${USAGE}`);
    return 2;
  }
  try {
    const { values, force } = readArguments(command, rest);
    const url = io.env.AR_DATABASE_URL;
    if (!url) throw new Usage("AR_DATABASE_URL is not set.");
    const place = (option: string) => resolve(io.cwd, values[option] as string);
    const keyDir = place("--key-dir");
    const say = (verb: string, where: string, result: { bytes: number; keys: string[] }) =>
      io.print(`${verb} ${where}: ${result.bytes} bytes. Key files: ${result.keys.join(", ") || "none"}.`);
    if (command === "restore") {
      say("Restored", place("--from"), await restoreServer({ url, keyDir, from: place("--from"), force }));
      return 0;
    }
    if (values["--into"] === undefined) {
      say("Backed up to", place("--to"), backupServer({ url, keyDir, to: place("--to") }));
      return 0;
    }
    const into = place("--into");
    const now = new Date();
    const to = join(into, backupName(now));
    mkdirSync(into, { recursive: true, mode: 0o700 });
    say("Backed up to", to, backupServer({ url, keyDir, to, now: () => now }));
    const left = interruptedBackups(into);
    if (left.length > 0) io.print(`Left by a backup that was interrupted, remove by hand: ${left.join(", ")}`);
    if (values["--keep"] !== undefined) {
      try {
        const removed = removeOldBackups({ into, days: Number(values["--keep"]), just: basename(to), now });
        if (removed.length > 0) io.print(`Removed, older than ${values["--keep"]} days: ${removed.join(", ")}`);
      } catch (error) {
        const why = error instanceof Error ? error.message : String(error);
        io.error(`The backup is complete, but the older ones could not be cleared: ${why}`);
        return 1;
      }
    }
    return 0;
  } catch (error) {
    if (error instanceof Usage) {
      io.error(error.message);
      return 2;
    }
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
  process.exitCode = await runServerBackupCli(process.argv.slice(2), {
    env: process.env,
    cwd: process.env.INIT_CWD || process.cwd(),
    print: (line) => process.stdout.write(`${line}\n`),
    error: (line) => process.stderr.write(`${line}\n`),
  });
}
