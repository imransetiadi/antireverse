// Slice 48c. A text nested some thousand levels deep fills the stack: the parser, the passes and the printer walk a
// tree by calling themselves. This module says what such an end is, and counts those that are caught.
//
// The engine never throws, so it catches a stack overflow in several places, and each of them counts it here:
//   - where a file is hardened (engine.ts): the file says `tooDeep`, and that result may be put aside when the file
//     is taken a second time;
//   - where what is planted is tried or planted (engine.ts);
//   - where a text too deep to walk is answered for with care instead of failing: how a script loads others
//     (scripts.ts), and whether a text is a module (passes/integrity.ts).
// On a larger stack each of these may end otherwise, so the command does its computation again in a thread when the
// list has grown (deep.ts), and names the texts in its note. The list is for that only. Nothing that the engine
// returns depends on it.
//
// One place does not catch it: a file is read as a script and, where that fails, as a module (babel.ts). A full
// stack says nothing about which of the two the file is, so it ends the reading.

/** True for the error that the engine of JavaScript throws when the stack is full. */
export function isStackOverflow(error: unknown): boolean {
  return error instanceof RangeError && /call stack/i.test(error.message);
}

const caught: string[] = [];

/**
 * To be called where an error is caught and answered for: when it is a stack overflow it is put on the list, with the
 * name of the text that it was met in (a file of the bundle), or `""` where the text has none.
 */
export function noteStackOverflow(error: unknown, text = ""): void {
  if (isStackOverflow(error)) caught.push(text);
}

/** The stack overflows that were caught and answered for in this thread so far: the name of the text of each. */
export function stackOverflowsCaught(): readonly string[] {
  return caught;
}
