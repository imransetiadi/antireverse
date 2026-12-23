// Slice 43: how long the fuzzing runs. On a pull request each property tries a fixed number of inputs from one fixed
// seed, so that a pull request never fails by chance. At night (.github/workflows/fuzz.yml) the seed is new and each
// property goes on for FUZZ_SECONDS. A failure names the seed, the path to the smallest input and the input itself:
//
//   FUZZ_SEED=<seed> FUZZ_PATH=<path> npx vitest run --project fuzz -t "<name of the property>"
//
// tries that one input again. The property about the API keeps what earlier requests made, so for that one leave
// FUZZ_PATH out and give FUZZ_SECONDS as it was: the same requests then come in the same order.
import type fc from "fast-check";

/** The seed of every pull request. Any number does; a new one finds other things, and breaks what was compared. */
const SEED = 20_261_223;
/** A shorter run reaches too little for what is counted at its end, and would fail without a defect. */
const SECONDS_MIN = 20;
const seconds = numberOf("FUZZ_SECONDS", 0);
if (seconds !== 0 && seconds < SECONDS_MIN) throw new Error(`FUZZ_SECONDS is ${SECONDS_MIN} at least.`);
const seed = numberOf("FUZZ_SEED", SEED);
const path = process.env.FUZZ_PATH;

/** The whole number in a variable of the environment, or `otherwise` where it is empty. */
function numberOf(name: string, otherwise: number): number {
  const text = process.env[name] || String(otherwise);
  if (!/^\d{1,10}$/.test(text)) throw new Error(`${name} is not a whole number.`);
  return Number(text);
}

/** Vitest gives a property this long: what it may run for, and time to look for the smallest input. */
export const TIME_LIMIT_MS = seconds * 1_000 + 120_000;

/** Whether a property tries many inputs, and so what they reached together can be counted. */
export const MANY = !path;

/** Tries a property: `runs` inputs on a pull request, as many as the time allows at night. */
export function options<T>(runs: number): fc.Parameters<T> {
  if (path) return { seed, path, endOnFailure: true };
  return seconds > 0
    ? { seed, numRuns: Number.MAX_SAFE_INTEGER, interruptAfterTimeLimit: seconds * 1_000 }
    : { seed, numRuns: runs };
}
