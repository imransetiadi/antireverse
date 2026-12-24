// Slice 48c: a bundle with a file nested too deep.
//
// The parser, the passes and the printer walk a tree by calling themselves. The thread that Node starts with has a
// stack of about one megabyte and reads some 400 calls or arrays inside each other, 1,300 terms joined by `+` or an
// `else if` chain of 1,700: beyond that a file that is good JavaScript ends with a stack overflow.
//
// What the command does about it (Jev again_in_a_thread_when_too_deep, 0.84; computation_again_in_thread, 1.00): its
// computation is one function of plain data, `compute`. When that meets a stack overflow, the same function is
// called again in a thread with a larger stack, with the same input, and its result comes back as a message.
// Everything else of the command (reading, notes, checks, writing, registering, the report) happens once, in the
// thread it started in. The engine stays what it is: synchronous, and unchanged for those who call it.
//
// This module is its own thread entry: the thread loads the file that started it, the source in the repository and
// the compiled file in the package.
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { type BundleInput, type BundleOptions, type BundleResult, hardenBundle, tooDeepResult } from "./engine.ts";
import { applyIntegrity } from "./passes/integrity.ts";
import { stackOverflowsCaught } from "./stack.ts";

/**
 * The stack of the thread, in megabytes. Measured with it: some 26,000 calls inside calls, 28,000 arrays, a chain of
 * 45,000 calls, 90,000 terms joined by `+` or `&&` (ticket 48, section 48c).
 */
export const DEEP_STACK_MB = 64;

/** What the command computes: the engine for the whole bundle, and with `--integrity` the wrapper of each file. */
export interface Computation {
  input: BundleInput;
  options: BundleOptions;
  integrity: boolean;
}

export interface Computed {
  result: BundleResult;
  /** With `integrity`, for a bundle that came through: the wrapped code of each protected file, by path. */
  wrapped?: Record<string, string>;
  /** With `integrity`: the first file that the wrapper refused, and why. */
  refused?: { path: string; message: string };
  /**
   * A stack overflow was met. Either a file that is to be protected says `tooDeep`, or it was met in a text that is
   * only read for what it loads (stack.ts). In a thread with a larger stack the result may be another.
   */
  tooDeep: boolean;
  /** The files of the bundle in whose text one was met, each once, in the order they were read. */
  deep: string[];
}

/**
 * True when nothing stops the command before the wrapper: every file was read, and the Canaries are planted. (After a
 * leak, and where they have no room, the engine says that nothing is planted.)
 */
function cameThrough(result: BundleResult): boolean {
  return result.files.every((file) => file.error === undefined) && result.plantedIn !== null;
}

/**
 * The computation, in the thread that calls it. Pure: the same job gives the same bytes in every thread whose stack
 * holds it. It does not throw for a text that is too deep: the file says so. The engine sees to that for its own
 * readings, and this function for the wrapper, which would go by the words of a text that it cannot read.
 */
export function compute(job: Computation): Computed {
  const before = stackOverflowsCaught().length;
  let result = hardenBundle(job.input, job.options);
  let wrapped: Record<string, string> | undefined;
  let refused: { path: string; message: string } | undefined;
  if (job.integrity && cameThrough(result)) {
    wrapped = {};
    for (const file of result.files) {
      if (file.skipped) continue;
      const { path } = file;
      const met = stackOverflowsCaught().length;
      try {
        wrapped[path] = applyIntegrity(file.code, { module: file.module === true, path });
      } catch (error) {
        refused = { path, message: error instanceof Error ? error.message : String(error) };
      }
      if (stackOverflowsCaught().length > met) {
        const deep = tooDeepResult(path, job.input.sources[path] as string);
        result = { ...result, files: result.files.map((other) => (other === file ? deep : other)) };
        refused = undefined;
      } else if (refused === undefined) continue;
      wrapped = undefined;
      break;
    }
  }
  // Every file that says `tooDeep` is on the list: it was put there where the overflow was caught.
  const met = stackOverflowsCaught().slice(before);
  return {
    result,
    ...(wrapped === undefined ? {} : { wrapped }),
    ...(refused === undefined ? {} : { refused }),
    tooDeep: met.length > 0,
    deep: [...new Set(met)],
  };
}

/** The key of the job in the data of the thread: a thread that somebody else started has none, and does nothing. */
const JOB = "antireverse:computation";

/**
 * The same computation in a thread with a stack of `DEEP_STACK_MB`. Rejects when the thread ends without a result:
 * an error that nothing caught there, or a thread that could not be started.
 */
export function computeInThread(job: Computation): Promise<Computed> {
  return new Promise((resolve, reject) => {
    const thread = new Worker(new URL(import.meta.url), {
      workerData: { [JOB]: job },
      resourceLimits: { stackSizeMb: DEEP_STACK_MB },
    });
    thread.once("message", (computed: Computed) => resolve(computed));
    thread.once("error", reject);
    // After a result this changes nothing: the promise is settled.
    thread.once("exit", (code) => reject(new Error(`the thread ended with code ${code} and no result`)));
  });
}

const given: unknown = isMainThread ? undefined : (workerData as Record<string, unknown> | null | undefined)?.[JOB];
if (given !== undefined && parentPort !== null) parentPort.postMessage(compute(given as Computation));
