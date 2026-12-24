// Public types of the harden engine. The engine is pure (no I/O) and deterministic.

import type { Profile, TransformSummary } from "@antireverse/protocol";
import type * as t from "@babel/types";
import type { File } from "@babel/types";
import type { Loading } from "./scripts.ts";

export type { Profile, TransformSummary } from "@antireverse/protocol";

/** What a pass is given: the seeded PRNG, the raw seed, and the Babel types namespace. */
export interface PassContext {
  rng: () => number;
  seed: number;
  types: typeof t;
  /**
   * Slice 47: set when the file may be a classic script, whose top-level names every other script of the page shares.
   * They stay as they are, and a name that Harden adds there ends in this text, which is the file's own.
   */
  shared?: string;
}

/** A single AST-to-AST transform. Mutates `ast` in place and reports how many nodes it changed. */
export interface Pass {
  name: "mangle" | "strings";
  /**
   * `note` says why the pass did nothing: for mangling, the file calls eval or uses `with`, which reach a local by its
   * name; for strings, the file has names of its own for `globalThis` and for what the decoder needs.
   */
  run(
    ast: File,
    ctx: PassContext,
  ): {
    count: number;
    note?: "eval" | "with" | "globalThis";
    /** The strings pass: how long each string is that it can encrypt, each once, the longest first (slice 48b). */
    lengths?: readonly number[];
  };
}

/** Options for `harden`. The budget guards per-file gzip overhead. */
export interface HardenOptions {
  profile: Profile;
  seed: number;
  /** A map from a file path to `"skip"` emits that file byte-identical. */
  protectionMap?: Record<string, "skip">;
  /** Overhead ceilings as percentages. Defaults: size 35, run 15. */
  budget?: { sizePct: number; runPct: number };
  /** How the files are loaded, where it is known better than from the files themselves (the HTML of the bundle). */
  loading?: Loading;
}

/** The result for one input file. */
export interface FileResult {
  path: string;
  /** The protected code, or the original when skipped or unparseable. */
  code: string;
  /**
   * True when the file was left as it was: the protection map says so, it is a declaration file, it could not be read,
   * or every form of it was over the size budget. A file that went through the passes is not skipped, also where its
   * text is the same afterwards.
   */
  skipped: boolean;
  /** When set, only a part was applied (string encryption was over budget or would break the file): the reason. */
  mangleOnly?: string;
  /** When set, the file could not be parsed and was passed through: the reason. */
  error?: string;
  /**
   * Slice 48c: the file ended with a stack overflow, in the parser, a pass or the printer. It is nested too deep for
   * the thread that the engine was called in; in a thread with a larger stack it may be read (the command does that).
   */
  tooDeep?: true;
  renamed: number;
  stringsEncrypted: number;
  /** Slice 48b: so many strings stay plain because all of them are over the budget; the longest were encrypted. */
  stringsPlain?: number;
  /** Slice 47: the file has no `import` or `export`, and the bundle says that it is loaded as a module. */
  module?: true;
  /** Slice 47: the file seems to make a worker out of text; what that worker takes from other files is not followed. */
  textWorker?: true;
}

export interface HardenResult {
  files: FileResult[];
  transform: TransformSummary;
}
