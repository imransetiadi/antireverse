// The harden engine: pure (no I/O), deterministic, and it never throws on valid JS — a file that cannot be
// parsed is reported, not thrown. Profiles: light = mangle; balanced = mangle + strings; maximum = balanced
// (heavier passes land in a later slice). Passes run mangle-first so the string decoder's 6+ character names
// can never collide with a mangled identifier (the mangler emits at most 5 characters).
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import type { Canary, LeakAllowlist, ManifestBeacon } from "@antireverse/protocol";
import { type CanaryScope, deriveCanaries } from "@antireverse/protocol/server";
import type * as t from "@babel/types";
import { generateCode, parseAsLoaded, sharesItsNames } from "./babel.ts";
import { type BeaconConfig, beaconStatement } from "./beacon.ts";
import {
  holdsPlanted,
  isDeclarationFile,
  markerIsWhole,
  type PlantedMarker,
  plantCanaries,
  plantedWhole,
  SPARE_BYTES,
  withStatement,
} from "./canaries.ts";
import { EMPTY_ALLOWLIST, type LeakFinding, scanLeaks } from "./leaks/scan.ts";
import { assertMarkerBuildId } from "./marker.ts";
import { createManglePass } from "./passes/mangle.ts";
import { createStringsPass } from "./passes/strings.ts";
import { mulberry32 } from "./rng.ts";
import { type Loading, loadingOf } from "./scripts.ts";
import { isStackOverflow, noteStackOverflow } from "./stack.ts";
import type { FileResult, HardenOptions, HardenResult, Pass, TransformSummary } from "./types.ts";

/** Default overhead ceilings (percent). Balanced holds size ≤ 35% and run ≤ 15% per PERFORMANCE.md. */
export const DEFAULT_BUDGET = { sizePct: 35, runPct: 15 } as const;

interface Transformed {
  code: string;
  renamed: number;
  stringsEncrypted: number;
  /** How long each string is that can be encrypted, each once, the longest first. Empty without the strings pass. */
  lengths: readonly number[];
  /** Why the mangle pass skipped the whole file: it calls eval (review finding F4) or uses `with`. */
  notMangled: "eval" | "with" | undefined;
  /** Why the strings pass skipped the whole file. */
  notEncrypted: "globalThis" | undefined;
}

/** Parses `code` fresh and runs the given passes in order. A fresh parse keeps each attempt independent. */
function transform(
  code: string,
  path: string,
  passes: Pass[],
  seed: number,
  isModule: boolean,
  isClassic: boolean,
): Transformed {
  const ast = parseAsLoaded(code, path, isModule, isClassic);
  const rng = mulberry32(seed);
  const shared = sharesItsNames(ast, path)
    ? { shared: createHash("sha256").update(`${path}\0${code}`).digest("hex").slice(0, 8) }
    : {};
  const ctx = { rng, seed, types: undefined as unknown as typeof t, ...shared };
  let renamed = 0;
  let stringsEncrypted = 0;
  let notMangled: Transformed["notMangled"];
  let notEncrypted: Transformed["notEncrypted"];
  let lengths: readonly number[] = [];
  for (const pass of passes) {
    const said = pass.run(ast, ctx);
    const { count, note } = said;
    if (pass.name === "mangle") {
      renamed = count;
      if (note !== "globalThis") notMangled = note;
    } else {
      stringsEncrypted = count;
      lengths = said.lengths ?? [];
      if (note === "globalThis") notEncrypted = note;
    }
  }
  return { code: generateCode(ast), renamed, stringsEncrypted, lengths, notMangled, notEncrypted };
}

/** gzip-size overhead of `out`, and `spare` bytes, over `original`, as a percentage. 0 when the original is empty. */
function sizeOverheadPct(original: string, out: string, spare = 0): number {
  const before = gzipSync(Buffer.from(original, "utf8")).length;
  if (before === 0) return 0;
  const after = gzipSync(Buffer.from(out, "utf8")).length + spare;
  return ((after - before) / before) * 100;
}

const MANGLING_SKIPPED = {
  eval: "mangling skipped: the file calls eval, which can reference a local by name",
  with: "mangling skipped: the file uses `with`, in which a name can be a local or a property",
} as const;

const NOT_ENCRYPTED = {
  globalThis:
    "string encryption skipped: the file declares at its top what the decoder needs (atob, Uint8Array or TextDecoder) in a way that leaves the browser's own out of reach: as a function of a classic script, or together with globalThis",
} as const;

/** True when the file seems to make a worker out of the text of functions, where the decoded strings do not exist. */
const makesTextWorker = (code: string): boolean =>
  /\bcreateObjectURL\b/.test(code) && /\b(?:Shared)?Worker\b/.test(code);

/** Why the strings of this file stay plain (Jev leave_plain_and_say, 0.91), or undefined when they need not. */
function plainStrings(path: string, code: string, loading: Loading): string | undefined {
  if (loading.circles.has(path)) {
    return "string encryption skipped: the file is part of a circle of imports, so a function of it can run before the strings are decoded";
  }
  if (loading.unseen.has(path)) {
    return "string encryption skipped: the file exports, and it imports a file of the site that is not in the bundle or cannot be read; that file may import this one back and run a function of it before the strings are decoded";
  }
  if (loading.worklets.has(path)) {
    return "string encryption skipped: the file runs in a worklet, where there is nothing to decode strings with";
  }
  if (makesTextWorker(code)) {
    return "string encryption skipped: the file seems to make a worker out of the text of its own functions, where the decoded strings do not exist";
  }
  return undefined;
}

/**
 * A Build id of the right shape that names no Build. The room of a marker is measured with it; its letters pack as
 * badly as those of a real one, give or take a few bytes (`SPARE_BYTES`).
 */
export const NO_BUILD = "bld_5f3a9c1e7b2d4a6f8c0e1b3d";
/** What a file says that ended with a stack overflow (slice 48c). */
export const TOO_DEEP =
  "nested too deep for the stack of this thread: the text is read in a thread with a larger stack (the command does so), or with the expression split, or left as it is with a protection map";
/** Why the strings of the file that carries what is planted stay plain, where they left no room for it. */
const ROOM_FOR_PLANTED = "string encryption skipped: the file needed the room for what is planted";

/** In the estimate of how many strings fit, what one string weighs beside its length: its line in the decoder. */
const BESIDE_ITS_LENGTH = 12;
/**
 * The size grows more slowly than the weight of what is encrypted: text in base64 packs better the more of it there
 * is, and the decoder is paid once. The first try takes this exponent (a catalogue of messages gave 0.5 to 0.65); each
 * later try reads the exponent off the tries before it.
 */
const FIRST_EXPONENT = 0.6;
/** The estimate asks for a little less than the room that is left, so that a try fits more often than not. */
const A_LITTLE_LESS = 0.9;
/** Enough of the room is used: no other number of strings is tried. */
const ENOUGH = 0.85;
/** How many numbers of strings are tried for one file. Each try reads and writes the file once. */
const TRIES = 4;

/**
 * Slice 48b (Jev longest_first, 0.98): the strings of this file are over its budget when all are encrypted. So many of
 * them are, the longest first, as fit. How many fit is estimated and tried, at most `TRIES` times: the estimate goes
 * through the lightest file that is known to be too large, which at first is the file with every string.
 * `undefined` when no try fits.
 *
 * `again(n)` is the file with its `n` longest strings encrypted and `size` its overhead in percent; `withNone` and
 * `withAll` are that overhead with no string and with every string.
 */
function withSomeStrings(
  again: (atMost: number) => Transformed,
  size: (out: Transformed) => number,
  lengths: readonly number[],
  sizePct: number,
  withNone: number,
  withAll: number,
): Transformed | undefined {
  // upTo[n]: what the n longest strings weigh together.
  const upTo = [0];
  for (const length of lengths) upTo.push((upTo.at(-1) as number) + length + BESIDE_ITS_LENGTH);
  const room = sizePct - withNone;
  // `used` is what the strings add to the file with names only, in percent of the original.
  let above = { count: lengths.length, weight: upTo.at(-1) as number, used: withAll - withNone };
  let below: typeof above | undefined;
  let best: Transformed | undefined;
  let exponent = FIRST_EXPONENT;
  for (let tries = 0; tries < TRIES; tries++) {
    const weight = above.weight * ((room * A_LITTLE_LESS) / above.used) ** (1 / exponent);
    let atMost = 0;
    while (atMost + 1 < above.count && (upTo[atMost + 1] as number) <= weight) atMost++;
    // The estimate holds none where the decoder is most of what the strings cost. The one longest string is tried
    // all the same, unless it is known to be too much: "not one string fits" is said of a file that was tried.
    if (atMost === 0 && below === undefined && above.count > 1) atMost = 1;
    // No more than the number that fits already: nothing to gain.
    if (atMost <= (below?.count ?? 0)) break;
    const some = again(atMost);
    const tried = { count: atMost, weight: upTo[atMost] as number, used: size(some) - withNone };
    // The two files that are known and nearest to what is looked for, the lighter first.
    let nearest: [typeof above, typeof above];
    if (tried.used <= room) {
      best = some;
      below = tried;
      if (tried.used >= room * ENOUGH) break;
      nearest = [tried, above];
    } else {
      nearest = below === undefined ? [tried, above] : [below, tried];
      above = tried;
    }
    const [lighter, heavier] = nearest;
    const read = Math.log(heavier.used / lighter.used) / Math.log(heavier.weight / lighter.weight);
    if (Number.isFinite(read)) exponent = Math.min(1.5, Math.max(0.2, read));
  }
  return best;
}

/** What becomes of a file that is nested too deep: it says so, and its code is as it was. */
export function tooDeepResult(path: string, code: string): FileResult {
  return { path, code, skipped: true, error: TOO_DEEP, tooDeep: true, renamed: 0, stringsEncrypted: 0 };
}

function hardenOne(
  path: string,
  code: string,
  options: HardenOptions,
  loading: Loading,
  /**
   * What the bundle plants in this file (slice 48b), and how many bytes more it may weigh: the strings leave the room
   * for it. Given for the one file that holds what is planted, when it is taken again.
   */
  beside?: { text: string; spareBytes: number },
  /** Is given the code of a file that has only a part of its strings encrypted as it would be with none of them. */
  namesOnly?: Map<string, string>,
): FileResult {
  // A declaration file carries only types: it is emitted unchanged (and is never planted into).
  if (options.protectionMap?.[path] === "skip" || isDeclarationFile(path)) {
    return { path, code, skipped: true, renamed: 0, stringsEncrypted: 0 };
  }
  // It filled the stack while it was read for how it loads. The passes take another stack than that reading, and at
  // the edge the file came through them: a script of a worklet with strings that it cannot decode (slice 48c).
  if (loading.tooDeep.has(path)) return tooDeepResult(path, code);

  const sizePct = options.budget?.sizePct ?? DEFAULT_BUDGET.sizePct;
  const encrypts = options.profile === "balanced" || options.profile === "maximum";
  const plain = encrypts ? plainStrings(path, code, loading) : undefined;
  const wantsStrings = encrypts && plain === undefined;
  const isModule = loading.modules.has(path);
  const isClassic = loading.classic.has(path);

  try {
    const manglePass = createManglePass();
    const passes: Pass[] = wantsStrings ? [manglePass, createStringsPass()] : [manglePass];
    const primary = transform(code, path, passes, options.seed, isModule, isClassic);

    // Both where both hold: a file that calls eval and gives up its strings says the two.
    const reasons = (ofStrings: string | undefined): string | undefined =>
      [primary.notMangled ? MANGLING_SKIPPED[primary.notMangled] : undefined, ofStrings]
        .filter((part) => part !== undefined)
        .join("; ") || undefined;
    // The candidate we intend to ship, and why it is not fully protected (if so).
    let candidate: {
      code: string;
      renamed: number;
      stringsEncrypted: number;
      stringsPlain?: number;
      reason: string | undefined;
    } = {
      code: primary.code,
      renamed: primary.renamed,
      stringsEncrypted: primary.stringsEncrypted,
      reason: reasons(plain ?? (primary.notEncrypted ? NOT_ENCRYPTED[primary.notEncrypted] : undefined)),
    };

    // Budget guard 1: if string encryption pushed gzip size over budget, the longest strings that fit are encrypted
    // and the rest stay plain (slice 48b); where not one fits, the file falls back to mangle-only.
    if (wantsStrings && candidate.stringsEncrypted > 0) {
      // The size that counts for the strings: the file, and what is planted in it where that is known.
      const size = (out: string): number =>
        beside === undefined
          ? sizeOverheadPct(code, out)
          : sizeOverheadPct(code, withStatement(out, beside.text), beside.spareBytes);
      const overhead = size(primary.code);
      if (overhead > sizePct) {
        const again = (strings?: Pass): Transformed =>
          transform(code, path, [createManglePass(), ...(strings ? [strings] : [])], options.seed, isModule, isClassic);
        const mangleOnly = again();
        const withNone = size(mangleOnly.code);
        const some =
          withNone < sizePct
            ? withSomeStrings(
                (atMost) => again(createStringsPass({ atMost })),
                (out) => size(out.code),
                primary.lengths,
                sizePct,
                withNone,
                overhead,
              )
            : undefined;
        if (some !== undefined) namesOnly?.set(path, mangleOnly.code);
        const all = primary.lengths.length;
        candidate =
          some === undefined
            ? {
                code: mangleOnly.code,
                renamed: mangleOnly.renamed,
                stringsEncrypted: 0,
                reason: reasons(
                  beside === undefined
                    ? `string encryption skipped: gzip size +${overhead.toFixed(1)}% over the ${sizePct}% budget`
                    : ROOM_FOR_PLANTED,
                ),
              }
            : {
                code: some.code,
                renamed: some.renamed,
                stringsEncrypted: some.stringsEncrypted,
                stringsPlain: all - some.stringsEncrypted,
                reason: reasons(
                  `string encryption in part: the ${some.stringsEncrypted} longest of ${all} strings; all of them${beside === undefined ? "" : " beside what is planted"} would be gzip size +${overhead.toFixed(1)}%, over the ${sizePct}% budget`,
                ),
              };
      }
    }

    // Budget guard 2 (the gate on what actually ships, every profile): if the chosen output is still over
    // budget, emit the file unchanged. Nothing over budget is ever shipped (review finding F3).
    const shippedOverhead = sizeOverheadPct(code, candidate.code);
    if (candidate.code !== code && shippedOverhead > sizePct) {
      const reason = `emitted unchanged: protected output +${shippedOverhead.toFixed(1)}% over the ${sizePct}% budget`;
      return { path, code, skipped: true, mangleOnly: reason, renamed: 0, stringsEncrypted: 0 };
    }

    return {
      path,
      code: candidate.code,
      skipped: candidate.code === code,
      ...(candidate.reason ? { mangleOnly: candidate.reason } : {}),
      renamed: candidate.renamed,
      stringsEncrypted: candidate.stringsEncrypted,
      ...(candidate.stringsPlain ? { stringsPlain: candidate.stringsPlain } : {}),
      ...(isModule ? { module: true as const } : {}),
      ...(makesTextWorker(code) ? { textWorker: true as const } : {}),
    };
  } catch (error) {
    // A file that will not parse is reported and passed through unchanged; the engine never throws.
    // So is a file that is nested too deep (slice 48c), in its own words: it is good JavaScript, and the stack of
    // this thread was full, in the parser, a pass or the printer. It is counted, as every stack overflow that is
    // caught (stack.ts): this result may be put aside, where a file is taken a second time.
    if (isStackOverflow(error)) {
      noteStackOverflow(error, path);
      return tooDeepResult(path, code);
    }
    const message = error instanceof Error ? error.message : String(error);
    return { path, code, skipped: true, error: `parse error: ${message}`, renamed: 0, stringsEncrypted: 0 };
  }
}

/**
 * Hardens a set of files. Deterministic: the same files, profile and seed give byte-identical output. Never
 * throws on valid JS; a parse failure is reported per file.
 */
export function harden(files: Record<string, string>, options: HardenOptions): HardenResult {
  return hardenEach(files, options, options.loading ?? loadingOf(files));
}

function hardenEach(
  files: Record<string, string>,
  options: HardenOptions,
  loading: Loading,
  namesOnly?: Map<string, string>,
): HardenResult {
  const results: FileResult[] = [];
  for (const [path, code] of Object.entries(files)) {
    results.push(hardenOne(path, code, options, loading, undefined, namesOnly));
  }
  return { files: results, transform: summaryOf(results) };
}

function summaryOf(results: readonly FileResult[]): TransformSummary {
  return {
    mangled: results.reduce((n, r) => n + r.renamed, 0),
    strings_encrypted: results.reduce((n, r) => n + r.stringsEncrypted, 0),
    files_mangle_only: results.filter((r) => r.mangleOnly !== undefined).length,
    integrity: false,
  };
}

/** The input of a whole-bundle harden: the JS sources, plus the bundle's other text files and all file names. */
export interface BundleInput {
  /** JavaScript/TypeScript sources to protect, keyed by path relative to the bundle (posix). */
  sources: Record<string, string>;
  /** The bundle's other text files (JSON, HTML, CSS, maps…): scanned for leaks, never transformed. */
  extraFiles?: ReadonlyArray<{ path: string; text: string }>;
  /** Every file name of the bundle, binary ones included (checked for `*.map`). Defaults to the scanned paths. */
  fileNames?: readonly string[];
}

export interface BundleOptions extends HardenOptions {
  /** Reviewed findings, by fingerprint. Default: empty. */
  allow?: LeakAllowlist;
  /**
   * The App and version a registered Build's Canaries are scoped to (protocol derivation v2), so Builds with the
   * same pinned seed get different Canaries. Default: unscoped (v1).
   */
  canaryScope?: CanaryScope;
  /**
   * The Clone Beacon to plant (slice 10): its token, allowed origins and the API base URL. Planted together
   * with the Canaries, in the same file, in one planting step (the budget counts both). Default: none.
   */
  beacon?: BeaconConfig;
  /**
   * The integrity marker to plant (slice 21a): the Build id it names. Planted after the Canaries (and the beacon), in
   * the same file, with as many files as the size budget holds; it never fails the bundle. Default: none.
   */
  integrityMarker?: { buildId: string };
}

export interface BundleLeakScan {
  /** `failed` = at least one unsuppressed finding: nothing was transformed, planted or emitted. */
  status: "clean" | "suppressed" | "failed";
  findings: LeakFinding[];
  suppressed: number;
}

export interface BundleResult extends HardenResult {
  leakScan: BundleLeakScan;
  /** The seed actually used (`seed >>> 0`, plan amendment A1). */
  seed: number;
  /** The planted Canaries (empty when the scan failed). */
  canaries: Canary[];
  /** The path the Canary statement was planted in, or null when the scan failed or planting failed. */
  plantedIn: string | null;
  /** Why the Canaries could not be planted (the run must fail; they are never silently dropped). */
  plantError?: string;
  /** The planted Clone Beacon (token and origins; it sits in `plantedIn`), or null when none was asked for. */
  beacon: ManifestBeacon | null;
  /**
   * The planted integrity marker: the files it lists, in order (empty: it did not fit the size budget and was not
   * planted), of the `eligible` protected JavaScript files. Null when none was asked for, or nothing was planted.
   */
  integrity: PlantedMarker | null;
}

/**
 * The whole Harden pipeline for a bundle, in order: leak scan of the INPUT (every source and extra text file,
 * every file name) → transforms → Canary (+ Clone Beacon) planting → budget gate (the planted statement is counted) → result.
 * There is no option to skip the scan. On an unsuppressed finding nothing is transformed or planted. Pure and
 * deterministic: the same input and seed give byte-identical files and the same Canaries.
 */
export function hardenBundle(input: BundleInput, options: BundleOptions): BundleResult {
  // The one input that throws: an integrity marker for something that is not a Build id (a programming error of the
  // caller, never a property of the bundle). Refused before the scan, so nothing is half done.
  if (options.integrityMarker !== undefined) assertMarkerBuildId(options.integrityMarker.buildId);
  const seed = options.seed >>> 0;
  const scanned = new Map<string, string>();
  for (const [path, text] of Object.entries(input.sources)) scanned.set(path, text);
  for (const f of input.extraFiles ?? []) if (!scanned.has(f.path)) scanned.set(f.path, f.text);
  const fileNames = input.fileNames ?? [...scanned.keys()];
  const scan = scanLeaks(
    [...scanned].map(([path, text]) => ({ path, text })),
    fileNames,
    options.allow ?? EMPTY_ALLOWLIST,
  );

  const emptyTransform: TransformSummary = { mangled: 0, strings_encrypted: 0, files_mangle_only: 0, integrity: false };
  if (scan.findings.length > 0) {
    return {
      leakScan: { status: "failed", findings: scan.findings, suppressed: scan.suppressed },
      seed,
      files: [],
      transform: emptyTransform,
      canaries: [],
      plantedIn: null,
      beacon: null,
      integrity: null,
    };
  }
  const leakScan: BundleLeakScan = {
    status: scan.suppressed > 0 ? "suppressed" : "clean",
    findings: [],
    suppressed: scan.suppressed,
  };

  const { protectionMap, budget } = options;
  const loading = loadingOf(input.sources, input.extraFiles);
  const hardenOptions: HardenOptions = {
    profile: options.profile,
    seed,
    loading,
    ...(protectionMap ? { protectionMap } : {}),
    ...(budget ? { budget } : {}),
  };
  const namesOnly = new Map<string, string>();
  const result = hardenEach(input.sources, hardenOptions, loading, namesOnly);
  const canaries = options.canaryScope ? deriveCanaries(seed, options.canaryScope) : deriveCanaries(seed);
  const wanted = options.beacon;
  try {
    // A bad beacon configuration throws here and becomes a plant error: the engine never throws.
    const beacon = wanted ? beaconStatement(wanted.appId, wanted.token, wanted.origins, wanted.endpoint) : undefined;
    const sizeBudget = { originals: input.sources, sizePct: budget?.sizePct ?? DEFAULT_BUDGET.sizePct };
    // What is planted comes before the strings, in the one file that holds it (slice 48b, Jev
    // holder_taken_again_with_planted_counted, 0.95). Every file has filled its own budget with strings. The file that
    // holds what is planted is then hardened once more with the planted text counted beside its strings: it keeps the
    // longest that fit beside it, and says so. The other files keep their strings. (Slice 48a had the rule for the
    // Canaries only, and the file gave up every string.)
    //
    // Which file that is: the file that held it before this slice (Jev holder_chosen_as_before_the_slice, 0.78, after
    // the review). Then a file had all its strings or none, and the first by path in which the Canaries still fitted
    // was taken. A file that has only some of its strings now, because all of them were over its budget, had none
    // then: it is asked as it is with the planted text counted. As first built it counted as full, and the Canaries
    // went on to a file where the marker had no room.
    //
    // The room is measured with a marker that names no Build, asked for or not (Jev marker_room_counted_always, 0.96):
    // the strings of a file then depend neither on the Build id, which is new at every run, nor on whether a marker
    // is planted, and two runs are the same bytes apart from the marker's line, as docs/harden.md promises.
    const measured = { buildId: NO_BUILD };
    const holds = (file: FileResult): boolean => holdsPlanted(file, canaries, sizeBudget, beacon);
    // A file that has no room for the Canaries without one encrypted string has none beside some. Asked first (slice
    // 53b, Jev ask_the_version_without_strings_first, 0.96): that is one gzip, and to harden a file again reads and
    // prints it up to six times. In a bundle of thousands of small files, none of which has the room, that was minutes.
    const hasRoom = (path: string, withoutStrings: string): boolean =>
      holds({ path, code: withoutStrings, skipped: false, renamed: 0, stringsEncrypted: 0 });
    let files: readonly FileResult[] = result.files;
    const withPlanted = (path: string, marker?: { buildId: string }, spareBytes = 0): FileResult =>
      hardenOne(path, input.sources[path] as string, hardenOptions, loading, {
        text: plantedWhole(files, path, canaries, beacon, marker),
        spareBytes,
      });
    const swapped = (file: FileResult): FileResult[] => files.map((other) => (other.path === file.path ? file : other));
    const byPath = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    // 1. The first file by path that holds the Canaries: as it is, or, where it has only a part of its strings, as it
    //    is with the planted text counted.
    let holder: FileResult | undefined;
    const giveWay = (path: string, marker?: { buildId: string }): FileResult | undefined => {
      const lighter = withPlanted(path, marker);
      if (!holds(lighter)) return undefined;
      files = swapped(lighter);
      return lighter;
    };
    // The files with room for the Canaries that did not hold them with a marker counted: see 3.
    const roomForCanaries: string[] = [];
    for (const file of byPath) {
      if (file.stringsPlain === undefined) {
        if (holds(file)) holder = file;
      } else if (hasRoom(file.path, namesOnly.get(file.path) as string)) {
        holder = giveWay(file.path, measured);
        if (holder === undefined) roomForCanaries.push(file.path);
      }
      if (holder !== undefined) break;
    }
    // 2. No file holds them: the strings give way. The first file by path that holds all its strings, and holds the
    //    Canaries with fewer.
    if (holder === undefined) {
      for (const file of byPath) {
        if (file.stringsEncrypted === 0 || file.stringsPlain !== undefined) continue;
        const source = input.sources[file.path] as string;
        const light = hardenOne(file.path, source, { ...hardenOptions, profile: "light" }, loading);
        if (!hasRoom(file.path, light.code)) continue;
        holder = giveWay(file.path, measured);
        if (holder !== undefined) break;
        roomForCanaries.push(file.path);
      }
    }
    // 3. No file holds them with a marker counted, and one has the room without it (slice 53b): a file that a minifier
    //    wrote as Harden prints is, with no string encrypted, the text that it was, and nothing is planted into that.
    //    The marker gives way, as it never fails a build: in the first file that holds the Canaries as it is, else in
    //    the first whose strings give way to them.
    holder ??= byPath.find(holds);
    if (holder === undefined) {
      for (const path of roomForCanaries.sort()) {
        holder = giveWay(path);
        if (holder !== undefined) break;
      }
    }
    // 4. A marker would list fewer files in that file than it could: the strings give way to it too, where that makes it
    //    list more. First with a few bytes spared for the id of the run, which may weigh more than the one that is
    //    measured (Jev spare_bytes, 0.76); where they are what keeps the list out, without them. The file still has to
    //    hold the Canaries then: as a minifier wrote it, it can be the same text without encrypted strings, and nothing
    //    is planted into a file that Harden did not change (Jev stay_unless_the_lighter_file_holds_them, 0.81).
    if (holder !== undefined && holder.stringsEncrypted > 0) {
      const { path } = holder;
      const listed = (theFiles: readonly FileResult[], spareBytes: number): PlantedMarker | undefined => {
        try {
          return plantCanaries(theFiles, canaries, { ...sizeBudget, spareBytes }, beacon, measured, path).integrity;
        } catch {
          return undefined;
        }
      };
      for (const spareBytes of [SPARE_BYTES, 0]) {
        const now = listed(files, spareBytes);
        if (markerIsWhole(now)) break;
        const lighter = swapped(withPlanted(path, measured, spareBytes));
        if ((listed(lighter, spareBytes)?.files.length ?? 0) > (now?.files.length ?? 0)) files = lighter;
      }
    }
    // The file is chosen, and it alone is planted into: a file before it may have room for the Canaries as it is, and
    // was passed over for one that has room for the marker too. Throws where no file was found, with or without strings.
    const planted = plantCanaries(files, canaries, sizeBudget, beacon, options.integrityMarker, holder?.path);
    return {
      ...result,
      transform: summaryOf(planted.files),
      files: planted.files,
      leakScan,
      seed,
      canaries,
      plantedIn: planted.plantedIn,
      beacon: wanted ? { token: wanted.token, origins: [...wanted.origins] } : null,
      integrity: planted.integrity ?? null,
    };
  } catch (error) {
    const plantError = error instanceof Error ? error.message : String(error);
    return { ...result, leakScan, seed, canaries, plantedIn: null, plantError, beacon: null, integrity: null };
  }
}
