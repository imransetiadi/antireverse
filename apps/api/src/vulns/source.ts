import { closeSync, openSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { type Advisory, AdvisorySchema, readWith } from "@antireverse/protocol";
import { openedZip, readZip, type ZipLimits } from "./zip.ts";

/**
 * Where advisories come from (SDD §12A). Replaceable: the OSV archive in production, a fixture in tests. A
 * source only ever receives nothing and yields public advisories: no customer data goes to it.
 */
export interface VulnerabilitySource {
  advisories(): AsyncIterable<Advisory>;
}

/** What a source saw. */
export interface SourceStats {
  entries: number;
  valid: number;
  /** Not JSON, or not an advisory (or one of a time that the database does not take). */
  invalid: number;
  /** Not a `*.json` file. */
  skipped: number;
  /** Beyond a limit of the reader, and never inflated. */
  tooLarge: number;
}

const noStats = (): SourceStats => ({ entries: 0, valid: 0, invalid: 0, skipped: 0, tooLarge: 0 });

/** From OSV's own beginnings to a year that a clock may be wrong by; PostgreSQL takes neither the year 0 nor 10000. */
const TIMES = { from: 0, before: Date.UTC(3000, 0) } as const;

/** A record as an advisory with times that the database takes; null when it is none. */
function readAdvisory(record: unknown): Advisory | null {
  const parsed = readWith(AdvisorySchema, record);
  if (!parsed.success) return null;
  const advisory = parsed.data;
  for (const key of ["published", "modified", "withdrawn"] as const) {
    const time = advisory[key];
    if (time === undefined) continue;
    const at = Date.parse(time);
    if (!(at >= TIMES.from && at < TIMES.before)) return null;
    // An offset may be larger than PostgreSQL knows; OSV writes UTC, which keeps its fractions of a second.
    if (!time.endsWith("Z")) advisory[key] = new Date(at).toISOString();
  }
  return advisory;
}

/** The synthetic advisories the API's tests use. */
export const FIXTURE_ADVISORIES_FILE = fileURLToPath(new URL("../../test/fixtures/advisories.json", import.meta.url));

/** A source over a list of OSV records (already parsed): each is validated, the invalid ones counted and skipped. */
export function fixtureSource(records: readonly unknown[]): VulnerabilitySource & { stats: SourceStats } {
  const stats = noStats();
  return {
    stats,
    async *advisories() {
      for (const record of records) {
        stats.entries++;
        const advisory = readAdvisory(record);
        if (advisory === null) {
          stats.invalid++;
          continue;
        }
        stats.valid++;
        yield advisory;
      }
    },
  };
}

/** A fixture source over a JSON file holding an array of OSV records (a development fixture, or the tests'). */
export function fixtureSourceFromFile(path: string): VulnerabilitySource & { stats: SourceStats } {
  const records: unknown = JSON.parse(readFileSync(path, "utf8"));
  if (!Array.isArray(records)) throw new TypeError("The fixture file must hold a JSON array of advisories.");
  return fixtureSource(records);
}

/**
 * The OSV ecosystem archive (`npm/all.zip`), at a local path or already opened: one OSV record per `*.json` entry.
 * It is read piece by piece by the in-house reader (`readZip`), which refuses a malicious archive as a whole. An entry
 * that is not JSON, or not an advisory, or too large for one, is counted and skipped.
 */
export function osvZipSource(
  archive: string | number,
  limits: Partial<ZipLimits> = {},
): VulnerabilitySource & { stats: SourceStats } {
  const stats = noStats();
  return {
    stats,
    async *advisories() {
      const descriptor = typeof archive === "number" ? archive : openSync(archive, "r");
      try {
        for (const entry of readZip(openedZip(descriptor), limits)) {
          stats.entries++;
          if (!entry.name.endsWith(".json")) {
            stats.skipped++;
            continue;
          }
          if (entry.data === null) {
            stats.tooLarge++;
            continue;
          }
          let record: unknown;
          try {
            record = JSON.parse(entry.data.toString("utf8"));
          } catch {
            stats.invalid++;
            continue;
          }
          const advisory = readAdvisory(record);
          if (advisory === null) {
            stats.invalid++;
            continue;
          }
          stats.valid++;
          yield advisory;
        }
      } finally {
        if (typeof archive === "string") closeSync(descriptor);
      }
    },
  };
}
