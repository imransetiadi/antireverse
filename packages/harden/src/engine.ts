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
import { isDeclarationFile, type PlantedMarker, plantCanaries } from "./canaries.ts";
import { EMPTY_ALLOWLIST, type LeakFinding, scanLeaks } from "./leaks/scan.ts";
import { assertMarkerBuildId } from "./marker.ts";
import { createManglePass } from "./passes/mangle.ts";
import { createStringsPass } from "./passes/strings.ts";
import { mulberry32 } from "./rng.ts";
import { type Loading, loadingOf } from "./scripts.ts";
import type { FileResult, HardenOptions, HardenResult, Pass, TransformSummary } from "./types.ts";

/** Default overhead ceilings (percent). Balanced holds size ≤ 35% and run ≤ 15% per PERFORMANCE.md. */
export const DEFAULT_BUDGET = { sizePct: 35, runPct: 15 } as const;

interface Transformed {
  code: string;
  renamed: number;
  stringsEncrypted: number;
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
  for (const pass of passes) {
    const { count, note } = pass.run(ast, ctx);
    if (pass.name === "mangle") {
      renamed = count;
      if (note !== "globalThis") notMangled = note;
    } else {
      stringsEncrypted = count;
      if (note === "globalThis") notEncrypted = note;
    }
  }
  return { code: generateCode(ast), renamed, stringsEncrypted, notMangled, notEncrypted };
}

/** gzip-size overhead of `out` over `original`, as a percentage. 0 when the original is empty. */
function sizeOverheadPct(original: string, out: string): number {
  const before = gzipSync(Buffer.from(original, "utf8")).length;
  if (before === 0) return 0;
  const after = gzipSync(Buffer.from(out, "utf8")).length;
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

/** Why the strings of the file that carries the Canaries stay plain, where they left no room for them. */
const ROOM_FOR_CANARIES = "string encryption skipped: the file needed the room for the Canaries";

function hardenOne(
  path: string,
  code: string,
  options: HardenOptions,
  loading: Loading,
  /** A reason for which the strings of this file stay plain whatever the profile says. */
  plainBecause?: string,
): FileResult {
  // A declaration file carries only types: it is emitted unchanged (and is never planted into).
  if (options.protectionMap?.[path] === "skip" || isDeclarationFile(path)) {
    return { path, code, skipped: true, renamed: 0, stringsEncrypted: 0 };
  }

  const sizePct = options.budget?.sizePct ?? DEFAULT_BUDGET.sizePct;
  const encrypts = options.profile === "balanced" || options.profile === "maximum";
  const plain = encrypts ? (plainBecause ?? plainStrings(path, code, loading)) : undefined;
  const wantsStrings = encrypts && plain === undefined;
  const isModule = loading.modules.has(path);
  const isClassic = loading.classic.has(path);

  try {
    const manglePass = createManglePass();
    const passes: Pass[] = wantsStrings ? [manglePass, createStringsPass()] : [manglePass];
    const primary = transform(code, path, passes, options.seed, isModule, isClassic);

    // The candidate we intend to ship, and why it is not fully protected (if so).
    let candidate = {
      code: primary.code,
      renamed: primary.renamed,
      stringsEncrypted: primary.stringsEncrypted,
      // Both where both hold: a file that calls eval and gives up its strings says the two.
      reason:
        [
          primary.notMangled ? MANGLING_SKIPPED[primary.notMangled] : undefined,
          plain ?? (primary.notEncrypted ? NOT_ENCRYPTED[primary.notEncrypted] : undefined),
        ]
          .filter((part) => part !== undefined)
          .join("; ") || undefined,
    };

    // Budget guard 1: if string encryption pushed gzip size over budget, fall back to mangle-only.
    if (wantsStrings && candidate.stringsEncrypted > 0) {
      const overhead = sizeOverheadPct(code, primary.code);
      if (overhead > sizePct) {
        const mangleOnly = transform(code, path, [createManglePass()], options.seed, isModule, isClassic);
        candidate = {
          code: mangleOnly.code,
          renamed: mangleOnly.renamed,
          stringsEncrypted: 0,
          reason: `string encryption skipped: gzip size +${overhead.toFixed(1)}% over the ${sizePct}% budget`,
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
      ...(isModule ? { module: true as const } : {}),
      ...(makesTextWorker(code) ? { textWorker: true as const } : {}),
    };
  } catch (error) {
    // A file that will not parse is reported and passed through unchanged; the engine never throws.
    const message = error instanceof Error ? error.message : String(error);
    return { path, code, skipped: true, error: `parse error: ${message}`, renamed: 0, stringsEncrypted: 0 };
  }
}

/**
 * Hardens a set of files. Deterministic: the same files, profile and seed give byte-identical output. Never
 * throws on valid JS; a parse failure is reported per file.
 */
export function harden(files: Record<string, string>, options: HardenOptions): HardenResult {
  const results: FileResult[] = [];
  const loading = options.loading ?? loadingOf(files);
  for (const [path, code] of Object.entries(files)) {
    results.push(hardenOne(path, code, options, loading));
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
  const result = harden(input.sources, hardenOptions);
  const canaries = options.canaryScope ? deriveCanaries(seed, options.canaryScope) : deriveCanaries(seed);
  const wanted = options.beacon;
  try {
    // A bad beacon configuration throws here and becomes a plant error: the engine never throws.
    const beacon = wanted ? beaconStatement(wanted.appId, wanted.token, wanted.origins, wanted.endpoint) : undefined;
    const plant = (files: readonly FileResult[]) =>
      plantCanaries(
        files,
        canaries,
        { originals: input.sources, sizePct: budget?.sizePct ?? DEFAULT_BUDGET.sizePct },
        beacon,
        options.integrityMarker,
      );
    let planted: ReturnType<typeof plant>;
    try {
      planted = plant(result.files);
    } catch (noRoom) {
      // Strings give way to the Canaries (slice 48a, Jev strings_give_way_in_one_file, 0.86): where encrypted strings
      // fit the budget narrowly, nothing more does. The first file, by path, that holds the statement with names only
      // is taken again without them, and says so. The other files keep their strings.
      const encrypted = result.files
        .filter((file) => file.stringsEncrypted > 0)
        .map((file) => file.path)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      let lighter: ReturnType<typeof plant> | undefined;
      for (const path of encrypted) {
        const again = hardenOne(path, input.sources[path] as string, hardenOptions, loading, ROOM_FOR_CANARIES);
        try {
          lighter = plant(result.files.map((file) => (file.path === path ? again : file)));
          break;
        } catch {
          // This file has no room either way.
        }
      }
      if (lighter === undefined) throw noRoom;
      planted = lighter;
    }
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
