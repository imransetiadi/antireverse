// `npm run vulns:sync -w @antireverse/api [-- --file <zip> | --fixture <json> | --daily]`
// Imports npm advisories into the API's database. The API notices the import within a minute (a stopped one when it
// starts), matches every Organization's latest inventories again and opens the Incidents of newly opened Critical or
// High Findings.
//   (no option)       downloads the OSV archive (npm/all.zip), reads it, forgets it
//   --file <zip>      reads an OSV archive already on disk (no network)
//   --fixture <json>  reads a JSON array of OSV records (a development fixture; no network)
//   --daily           stays: downloads and imports when the list is a day old (a PostgreSQL server only)
// Environment: AR_DATABASE_URL (a PostgreSQL server; the API may run) or AR_DATA_DIR (default apps/api/.data/pg; the
// data directory has one owner at a time: stop the API first).
// Logs counts only: never a package name, a version or an advisory.
import { type ChildProcess, spawn } from "node:child_process";
import { closeSync } from "node:fs";
import { type Config, readConfig } from "../config.ts";
import { type OwnedDb, openDb } from "../db/db.ts";
import { consoleLogger } from "../log.ts";
import { lastImportAt } from "../stores/advisory-imports.ts";
import { importDaily } from "./daily.ts";
import { downloadTo, OSV_NPM_ARCHIVE_URL, openTemporaryFile } from "./download.ts";
import { fixtureSourceFromFile, osvZipSource, type SourceStats, type VulnerabilitySource } from "./source.ts";
import { syncAdvisories } from "./sync.ts";

const USAGE =
  "usage: npm run vulns:sync -w @antireverse/api [-- --file <osv npm zip> | --fixture <advisories json> | --daily]";

interface Args {
  file?: string;
  fixture?: string;
  daily?: true;
}

function parseArgs(argv: string[]): Args {
  const out: Args = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const value = argv[i + 1];
    if ((arg === "--file" || arg === "--fixture") && value !== undefined && !value.startsWith("--")) {
      out[arg === "--file" ? "file" : "fixture"] = value;
      i++;
    } else if (arg === "--daily") {
      out.daily = true;
    } else {
      throw new Error(USAGE);
    }
  }
  if (Object.keys(out).length > 1) throw new Error(USAGE);
  return out;
}

/** One line, no stack, no data: usage, limits, the archive's problem, the network's; never a record's text. */
function reason(error: unknown): string {
  if (error instanceof SyntaxError) return "the fixture is not valid JSON";
  if (!(error instanceof Error)) return "error";
  // `fetch failed` and an empty message of a refused connection say what happened in their cause or code only.
  const code = (error as { code?: unknown }).code ?? (error.cause as { code?: unknown } | undefined)?.code;
  const message = error.message || error.name;
  return typeof code === "string" && !message.includes(code) ? `${message} (${code})` : message;
}

async function withDb<T>(config: Config, use: (db: OwnedDb) => Promise<T>): Promise<T> {
  const db = await openDb({
    dataDir: config.dataDir,
    ...(config.databaseUrl === undefined ? {} : { databaseUrl: config.databaseUrl }),
    acceptNewer: config.acceptNewerDatabase,
    warn: (line) => consoleLogger.warn(line),
  });
  try {
    return await use(db);
  } finally {
    await db.close();
  }
}

async function store(config: Config, source: VulnerabilitySource & { stats: SourceStats }): Promise<void> {
  const began = Date.now();
  const counts = await withDb(config, (db) => syncAdvisories(db, source));
  if (counts.received === 0) throw new Error("The source holds no advisory: nothing was imported.");
  consoleLogger.info(
    `vulns:sync advisories received=${counts.received} inserted=${counts.inserted} updated=${counts.updated} unchanged=${counts.unchanged} invalid=${counts.invalid} too_large=${counts.tooLarge} skipped=${source.stats.skipped} seconds=${Math.round((Date.now() - began) / 1000)} peak_memory_mb=${Math.round(process.resourceUsage().maxRSS / 1024)}`,
  );
}

async function downloadAndStore(config: Config): Promise<void> {
  const descriptor = openTemporaryFile();
  try {
    consoleLogger.info("vulns:sync downloading the OSV npm archive");
    const bytes = await downloadTo(OSV_NPM_ARCHIVE_URL, descriptor);
    consoleLogger.info(`vulns:sync downloaded bytes=${bytes}`);
    await store(config, osvZipSource(descriptor));
  } finally {
    closeSync(descriptor);
  }
}

let running: ChildProcess | undefined;

/**
 * This command without `--daily`, in a process of its own: its 400 MB go back when it ends and are not held for the
 * rest of the day, and one that is killed for want of memory is a failure like another, tried again later and later.
 */
function importInChild(): Promise<void> {
  return new Promise((resolve, reject) => {
    const [script] = process.argv.slice(1);
    running = spawn(process.execPath, [...process.execArgv, script as string], { stdio: "inherit" });
    running.once("error", reject);
    running.once("exit", (code, signal) => {
      running = undefined;
      if (code === 0) resolve();
      else reject(new Error(`the import ended with ${signal === null ? `code ${code}` : signal}`));
    });
  });
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const config = readConfig(process.env);
  if (args.fixture !== undefined) return store(config, fixtureSourceFromFile(args.fixture));
  if (args.file !== undefined) return store(config, osvZipSource(args.file));
  if (args.daily !== true) return downloadAndStore(config);

  if (config.databaseUrl === undefined) {
    throw new Error("--daily needs AR_DATABASE_URL: a local data directory has one owner at a time, the API.");
  }
  // The first process of a container gets no default for these. An import in progress ends too, and is rolled back.
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.once(signal, () => {
      running?.kill("SIGKILL");
      process.exit(0);
    });
  }
  await importDaily({
    logger: consoleLogger,
    reason,
    lastImport: () => withDb(config, (db) => db.owner(lastImportAt)),
    importOnce: importInChild,
  });
}

main().catch((error: unknown) => {
  consoleLogger.warn(`vulns:sync failed: ${reason(error)}`);
  process.exit(1);
});
