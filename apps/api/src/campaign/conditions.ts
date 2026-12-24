// Whether the answers to a request follow a condition in one of its values (slice 58): pure functions of what the
// request gate holds. A value that is glued into a database query gives with a true condition what it gives alone,
// and with a false one it does not. What counts as "the same" is the measure of `isSameAnswer` for JSON; of a page it
// is its text piece by piece, because it repeats the word it was asked for and has times and tokens in it (D-448).
import type { ScanConditionWay } from "@antireverse/protocol";
import { givesData, isPage, isSameAnswer } from "./findings-scan.ts";
import type { GateHeld } from "./gate.ts";

const PARTS_MAX = 5000;
/** How much of a page's text the answer to a true condition has as well. What it adds is of no matter. */
const SAME_PART = 0.5;
/** At least three letters or digits: the number of a row and a separator say nothing. */
const SAYS = /[\p{L}\p{N}][^\p{L}\p{N}]*[\p{L}\p{N}][^\p{L}\p{N}]*[\p{L}\p{N}]/u;

/** The pieces of text of a page: line by line, without its tags. */
function textOf(held: GateHeld): ReadonlySet<string> {
  const parts = new Set<string>();
  for (const piece of held.body.split(">", PARTS_MAX)) {
    const tag = piece.indexOf("<");
    for (const line of (tag === -1 ? piece : piece.slice(0, tag)).split("\n", 200)) {
      const text = line.trim().slice(0, 300);
      if (SAYS.test(text)) parts.add(text);
    }
  }
  return parts;
}

/** An answer that says something else than whether the condition held: a refusal, or a failure of the target. */
export const saysNothing = ({ status, withheld }: GateHeld): boolean =>
  withheld || [401, 403, 406, 407, 429].includes(status) || status >= 500;

/**
 * True and false conditions in the order they are sent (D-451). It repeats itself after no number of requests from one
 * to eight: servers that answer in turns, some of them with other data, do not follow it.
 */
export const CONDITION_ORDER: readonly boolean[] = [true, false, false, true, true, false, false, true, false, true];

/** Follows the answers to true and false conditions, and says as soon as one of them does not fit. */
export interface Comparison {
  /** The answer to a true condition: is it the plain one still? */
  yes(held: GateHeld): boolean;
  /** The answer to a false condition: is it another one? */
  no(held: GateHeld): boolean;
  /** Whether a value changed nothing at all. */
  ignored(held: GateHeld): boolean;
}

/** Starts from the plain answer: records in JSON, or a page. Null: there is nothing to compare. */
export function compare(plain: GateHeld): Comparison | null {
  if (givesData(plain))
    return {
      yes: (held) => isSameAnswer(plain, held),
      no: (held) => !saysNothing(held) && !isSameAnswer(plain, held),
      ignored: (held) => isSameAnswer(plain, held),
    };
  if (plain.status !== 200 || !isPage(plain) || plain.withheld) return null;
  /** The text of the plain page: how many true and how many false answers had it too. */
  const pieces = [...textOf(plain)].map((text) => ({ text, yes: 0, no: 0 }));
  let [trues, falses] = [0, 0];
  /**
   * More of the text follows the condition — it is in every true answer and in no false one — than comes and goes in
   * another way. What never comes back is the time or the word that was asked for, and does not count.
   */
  const follows = (): boolean => {
    let more = 0;
    for (const { yes, no } of pieces) {
      if (yes === trues && no === 0) more += 1;
      else if ((yes !== trues || no !== falses) && (yes > 0 || no > 0)) more -= 1;
    }
    return more > 0;
  };
  return {
    yes(held) {
      if (held.status !== 200 || !isPage(held) || held.withheld) return false;
      const there = textOf(held);
      const same = pieces.filter((piece) => there.has(piece.text));
      trues += 1;
      for (const piece of same) piece.yes += 1;
      return same.length >= SAME_PART * pieces.length && follows();
    },
    no(held) {
      if (saysNothing(held)) return false;
      const there = textOf(held);
      falses += 1;
      for (const piece of pieces) if (there.has(piece.text)) piece.no += 1;
      return follows();
    },
    ignored(held) {
      const there = textOf(held);
      return pieces.every((piece) => there.has(piece.text));
    },
  };
}

/** The ways to try a value, the cheapest first. */
export const waysFor = (value: string): readonly ScanConditionWay[] =>
  /^\d{1,9}$/.test(value) ? ["number", "text"] : value === "" ? ["text"] : ["text", "like"];
