// Canary planting (slice 07): after all transforms, the Build's Canaries are appended as plain text (never
// string-encrypted) to exactly one emitted JavaScript file whose size budget still holds with the statement counted: the
// engine chooses it (`carriersInTurn`), and without a choice it is the first by path. The statement is one
// behaviour-neutral expression:
// `void {apiKey:"…",internalApi:"…",exportUrl:"…"};` — no binding, no global, no side effect, valid in an ES
// module and in a script. A skipped file is never planted into, and Canaries are never dropped silently: if no
// protected file can hold them within budget, planting throws with a clear message. From slice 10 the Clone
// Beacon statement (src/beacon.ts) is planted in the same step, into the same file, right after the Canaries.
// From slice 21a the integrity marker (src/marker.ts) follows them, in the same file. Unlike the Canaries it may be
// dropped: the file is chosen the same whether a marker is asked for or not, and the marker is then planted with as
// many files as the budget still holds — all, fewer, or none. It never fails a build.
import { gzipSync } from "node:zlib";
import { type Canary, INTEGRITY_LIMITS } from "@antireverse/protocol";
import { assertMarkerBuildId, markerFiles, markerStatement } from "./marker.ts";

/** The planted statement for a Build's Canaries (one key, two routes, per `CANARY_PLAN`). */
export function canaryStatement(canaries: readonly Canary[]): string {
  const key = canaries.find((c) => c.kind === "key");
  const routes = canaries.filter((c) => c.kind === "route");
  const [internalApi, exportUrl] = routes;
  if (!key || !internalApi || !exportUrl || canaries.length !== 3) {
    throw new Error("harden: a Build plants exactly one decoy key and two decoy routes");
  }
  // Decoy values are restricted by CANARY_VALUE_PATTERNS ([0-9A-Za-z_/]), so JSON quoting is exact.
  return `void {apiKey:${JSON.stringify(key.value)},internalApi:${JSON.stringify(internalApi.value)},exportUrl:${JSON.stringify(exportUrl.value)}};`;
}

export interface PlantableFile {
  path: string;
  code: string;
  /** Skipped files (protection map, a declaration file, an error, or every form over the budget) are never planted into. */
  skipped: boolean;
}

export interface PlantBudget {
  /** The original source per path: the base of the gzip size overhead. */
  originals: Record<string, string>;
  /** The per-file gzip size ceiling, in percent. */
  sizePct: number;
  /** Bytes that count beside a marker: `SPARE_BYTES` where a stand-in for the Build id is measured. Default: none. */
  spareBytes?: number;
}

/**
 * What a Build id may weigh more than the stand-in that the room of a marker is measured with (slice 53b, Jev
 * spare_bytes, 0.76). 24 digits pack a little better or worse than 24 others: of 1.4 million ids none weighed more than
 * 7 bytes more. Without it, strings that filled the room to the last byte left some ids a byte too little, and the
 * marker of that run listed one file fewer.
 */
export const SPARE_BYTES = 12;

/** A TypeScript declaration file (`.d.ts`, `.d.mts`, `.d.cts`): it may not contain a statement (TS1036). */
export function isDeclarationFile(path: string): boolean {
  return /\.d\.[mc]?ts$/i.test(path);
}

function gzipLen(code: string): number {
  return gzipSync(Buffer.from(code, "utf8")).length;
}

/** Appends the statement on its own line; a leading newline keeps it out of any trailing line comment. */
export function withStatement(code: string, statement: string): string {
  return `${code}${code.endsWith("\n") ? "" : "\n"}${statement}\n`;
}

/** The integrity marker as planted: the files it lists (none: not planted) of the `eligible` protected files. */
export interface PlantedMarker {
  files: string[];
  eligible: number;
}

/** True for a file that can hold what is planted: a protected one that may contain a statement. */
const mayHold = (file: PlantableFile): boolean => !file.skipped && !isDeclarationFile(file.path);

/** The files that can hold what is planted, by path. */
function candidatesOf(files: readonly PlantableFile[]): string[] {
  return files
    .filter(mayHold)
    .map((f) => f.path)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The files that a marker planted in `path` lists when it has all the room it wants. */
function listedIn(files: readonly PlantableFile[], path: string): string[] {
  return markerFiles(
    path,
    files.filter(mayHold).map((file) => ({ path: file.path, bytes: Buffer.byteLength(file.code, "utf8") })),
  );
}

/**
 * Everything that is planted in `path` when all of it fits: the Canary statement, the beacon, and the marker with
 * every file that it can list. The engine counts this text beside the strings of a file that it takes again, so that
 * what is planted has its room (slice 48b).
 */
export function plantedWhole(
  files: readonly PlantableFile[],
  path: string,
  canaries: readonly Canary[],
  beacon?: string,
  marker?: { buildId: string },
): string {
  const lines = [canaryStatement(canaries)];
  if (beacon !== undefined) lines.push(beacon);
  if (marker !== undefined) lines.push(markerStatement(marker.buildId, listedIn(files, path)));
  return lines.join("\n");
}

/**
 * True when `code`, which stands for the file at `path`, is within the budget with `spare` bytes more (always, where no
 * budget is given).
 */
function within(budget: PlantBudget | undefined, path: string, before: string, code: string, spare = 0): boolean {
  if (!budget) return true;
  const original = gzipLen(budget.originals[path] ?? before);
  const overhead = original === 0 ? Number.POSITIVE_INFINITY : ((gzipLen(code) + spare - original) / original) * 100;
  return overhead <= budget.sizePct;
}

/** The Canary statement, and the beacon's after it when there is one: what a file must hold to be planted into. */
function statementOf(canaries: readonly Canary[], beacon?: string): string {
  return beacon === undefined ? canaryStatement(canaries) : `${canaryStatement(canaries)}\n${beacon}`;
}

/**
 * True when `file` can be planted into and holds the Canaries, and the beacon when given, within the budget: the
 * question that `plantCanaries` asks of each file in turn. The engine asks it of one file (slice 48b). With `marker`:
 * and an integrity marker that lists this file (slice 49).
 */
export function holdsPlanted(
  file: PlantableFile,
  canaries: readonly Canary[],
  budget?: PlantBudget,
  beacon?: string,
  marker?: { buildId: string },
): boolean {
  if (!mayHold(file)) return false;
  const lines = [statementOf(canaries, beacon)];
  if (marker !== undefined) lines.push(markerStatement(marker.buildId, [file.path]));
  return within(budget, file.path, file.code, withStatement(file.code, lines.join("\n")));
}

/** True when the marker lists every file that it can list (or none was asked for). */
export function markerIsWhole(integrity: PlantedMarker | undefined): boolean {
  return integrity === undefined || integrity.files.length >= Math.min(integrity.eligible, INTEGRITY_LIMITS.filesMax);
}

/**
 * Plants `canaries` — and, when given, the Clone Beacon statement (slice 10) — into the first protected file
 * (sorted by path) that stays within `budget` with everything planted counted. One combined planting step: the
 * Canary statement and the beacon statement are appended together, each on its own line, to the same file, so
 * the budget counts both and they are never split across files. Returns the files (same order, only the planted
 * one changed) and the planted path. Throws when there is no protected file, or none fits the budget.
 * With `marker` (slice 21a) the integrity marker of that Build follows on its own line when it fits, with fewer
 * files or not at all when it does not; `integrity` says which.
 * With `into` only that file is asked: the engine has chosen it already (slice 53b, Jev tell_the_planter_which_file,
 * 0.78).
 */
export function plantCanaries<F extends PlantableFile>(
  files: readonly F[],
  canaries: readonly Canary[],
  budget?: PlantBudget,
  beacon?: string,
  marker?: { buildId: string },
  into?: string,
): { files: F[]; plantedIn: string; integrity?: PlantedMarker } {
  // A marker that names no Build is the caller's mistake: refused before anything is planted, so that it can never be
  // taken for a planting failure and cost the Canaries.
  if (marker !== undefined) assertMarkerBuildId(marker.buildId);
  const statement = statementOf(canaries, beacon);
  const what = beacon === undefined ? "Canaries" : "Canaries and the Clone Beacon";
  const candidates = candidatesOf(files);
  if (candidates.length === 0) {
    throw new Error(`harden: cannot plant ${what}: no protected file (every file was skipped)`);
  }
  const byPath = new Map(files.map((file) => [file.path, file]));
  for (const path of candidates) {
    if (into !== undefined && path !== into) continue;
    const file = byPath.get(path) as F;
    const fits = (code: string, spare = 0): boolean => within(budget, path, file.code, code, spare);
    let planted = withStatement(file.code, statement);
    if (!fits(planted)) continue;
    let integrity: PlantedMarker | undefined;
    if (marker !== undefined) {
      // The file is chosen; the marker takes what room is left: every listed file, else the longest prefix of the
      // list that fits, else nothing.
      const listed = listedIn(files, path);
      integrity = { files: [], eligible: candidates.length };
      for (let count = listed.length; count >= 1; count--) {
        const kept = listed.slice(0, count);
        const withMarker = withStatement(file.code, `${statement}\n${markerStatement(marker.buildId, kept)}`);
        if (!fits(withMarker, budget?.spareBytes)) continue;
        planted = withMarker;
        integrity.files = kept;
        break;
      }
    }
    return {
      files: files.map((f) => (f.path === path ? { ...f, code: planted } : f)),
      plantedIn: path,
      ...(integrity ? { integrity } : {}),
    };
  }
  throw new Error(
    `harden: cannot plant ${what} within the ${budget?.sizePct}% size budget: no protected file can hold the planted statement${beacon === undefined ? "" : "s"} (${candidates.length} tried). Protect a larger file of the bundle (the ${what} are never dropped).`,
  );
}
