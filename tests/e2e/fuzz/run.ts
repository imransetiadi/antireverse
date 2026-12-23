// Slice 43: how long the fuzzing runs. On a pull request each property tries a fixed number of inputs from one fixed
// seed, so that a pull request never fails by chance. At night (`.github/workflows/fuzz.yml`) the seed is new and each
// property goes on for FUZZ_SECONDS. A failure names the seed, the path to the smallest input and the input itself:
//
//   FUZZ_SEED=<seed> npx vitest run --project fuzz -t "<name of the property>"
//
// tries the very same inputs again (with FUZZ_SECONDS as it was, when the night found it).
import type fc from "fast-check";

/** The seed of every pull request. Any number does; a new one finds other things, and breaks what was compared. */
const SEED = 20_261_223;
const seconds = Number(process.env.FUZZ_SECONDS ?? 0);
const seed = Number(process.env.FUZZ_SEED || SEED);

/** Vitest gives a property this long: what it may run for, and time to look for the smallest input. */
export const TIME_LIMIT_MS = seconds * 1_000 + 120_000;

/** Tries a property: `runs` inputs on a pull request, as many as the time allows at night. */
export function options<T>(runs: number): fc.Parameters<T> {
  return seconds > 0
    ? { seed, numRuns: Number.MAX_SAFE_INTEGER, interruptAfterTimeLimit: seconds * 1_000 }
    : { seed, numRuns: runs };
}
