// Isomorphic: this module is safe for browsers. It must not import a Node built-in.

// What the operator `object_path` of a Virtual patch reads (slice 33d): does a text, a JSON value or a set of form
// fields hold a path that lodash (3.7.0 to 4.17.18: `set`, `update`, `zipObjectDeep` and the rest) follows through the
// given names and on to the name of a property? Shield has the same by hand (`object-path.ts` there).
//
// - A text is split as lodash splits it: runs without `.`, `[` and `]`, and `["…"]` or `['…']`, in which a backslash
//   stands for the character behind it. A quotation that is not closed or holds a line end is none.
// - Names compare exactly. What stands before them does not matter.
// - What follows must be the name of a property that a program could read (`isName`): of an empty name, one with white
//   space and one of closing marks only nobody gains anything, and sentences about JavaScript are full of them.
// - A JSON list of two elements or more is a path itself, and so are the values of one form field given repeatedly.
// Each function costs time linear in its input. No regular expression runs on it.

/** One field of a query or a form, percent-decoded once, `+` a space. */
export interface Field {
  readonly key: string;
  readonly value: string;
}

const LF = 10;
const CR = 13;
const SPACE = 32;
const DOT = 46;
const OPEN = 91;
const BACKSLASH = 92;
const CLOSE = 93;
const QUOTES = "\"'";
/** A segment of nothing but these ends a sentence. */
const CLOSING_MARKS = ")]}>\"'`,;:!?";

const isLineEnd = (code: number): boolean => code === LF || code === CR || code === 0x2028 || code === 0x2029;
const isDigit = (code: number): boolean => code >= 48 && code <= 57;

function isName(segment: string): boolean {
  let marksOnly = true;
  for (let at = 0; at < segment.length; at++) {
    if (segment.charCodeAt(at) <= SPACE) return false;
    marksOnly = marksOnly && CLOSING_MARKS.includes(segment.charAt(at));
  }
  return !marksOnly;
}

/** Follows the segments of one path. `names` are one name or two different ones. */
class Trail {
  readonly #names: readonly string[];
  /** How many of the names the last segments were, in order. */
  #passed = 0;

  constructor(names: readonly string[]) {
    this.#names = names;
  }

  /** Whether the path has now gone through the names and on to the name of a property. */
  step(segment: string): boolean {
    if (this.#passed === this.#names.length && isName(segment)) return true;
    if (segment === this.#names[this.#passed]) this.#passed += 1;
    else this.#passed = segment === this.#names[0] ? 1 : 0;
    return false;
  }
}

/** The segment `["…"]` or `['…']` at `at`, and where it ends; null when there is none. */
function quotedAt(text: string, at: number): { segment: string; end: number } | null {
  const quote = text.charAt(at + 1);
  if (quote === "" || !QUOTES.includes(quote)) return null;
  let segment = "";
  let copied = at + 2;
  for (let i = copied; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (isLineEnd(code)) return null;
    if (code === BACKSLASH) {
      if (i + 1 === text.length || isLineEnd(text.charCodeAt(i + 1))) return null;
      segment += text.slice(copied, i);
      copied = i + 1;
      i += 1;
    } else if (text.charAt(i) === quote) {
      return text.charCodeAt(i + 1) === CLOSE ? { segment: segment + text.slice(copied, i), end: i + 2 } : null;
    }
  }
  return null;
}

function pathThrough(text: string, names: readonly string[]): boolean {
  const trail = new Trail(names);
  let at = 0;
  while (at < text.length) {
    const code = text.charCodeAt(at);
    const quoted = code === OPEN ? quotedAt(text, at) : null;
    if (quoted !== null) {
      if (trail.step(quoted.segment)) return true;
      at = quoted.end;
    } else if (code === DOT || code === OPEN || code === CLOSE) {
      // Empty segments are passed over, as lodash 3 does.
      at += 1;
    } else {
      let end = at + 1;
      while (end < text.length && !".[]".includes(text.charAt(end))) end++;
      if (trail.step(text.slice(at, end))) return true;
      at = end;
    }
  }
  return false;
}

/** The text as a path, and each piece of it between double quotation marks: a path in a query language or in JSON. */
function textThrough(text: string, names: readonly string[]): boolean {
  if (!text.includes(names[0] as string) && !text.includes("\\")) return false;
  if (pathThrough(text, names)) return true;
  return text.includes('"') && text.split('"').some((piece) => pathThrough(piece, names));
}

/** An element of a list as lodash makes a segment of it; "" for one that gives no name a program reads. */
function segmentOf(element: unknown): string {
  let value = element;
  while (Array.isArray(value) && value.length === 1) value = value[0];
  if (typeof value === "string") return value;
  // A number, true, false or null: which name it is does not matter.
  return typeof value === "object" && value !== null ? "" : "0";
}

function listThrough(list: readonly unknown[], names: readonly string[]): boolean {
  // A list of one is no path, and unwrapped by the list around it: so each list is unwrapped once at most.
  if (list.length < 2) return false;
  const trail = new Trail(names);
  return list.some((element) => trail.step(segmentOf(element)));
}

/** Whether a string, a key or a list in `root`, a value from `JSON.parse`, is such a path. */
export function jsonThrough(root: unknown, names: readonly string[]): boolean {
  const open: unknown[] = [root];
  while (open.length > 0) {
    const value = open.pop();
    if (typeof value === "string") {
      if (textThrough(value, names)) return true;
    } else if (Array.isArray(value)) {
      if (listThrough(value, names)) return true;
      for (const element of value) open.push(element);
    } else if (typeof value === "object" && value !== null) {
      for (const [key, member] of Object.entries(value)) {
        if (textThrough(key, names)) return true;
        open.push(member);
      }
    }
  }
  return false;
}

/** `path`, `path[]` and `path[0]` name one list. */
function listOf(key: string): string {
  let end = key.length;
  while (key.charCodeAt(end - 1) === CLOSE) {
    let at = end - 2;
    while (isDigit(key.charCodeAt(at))) at--;
    if (key.charCodeAt(at) !== OPEN) break;
    end = at;
  }
  return key.slice(0, end);
}

/** Whether the name or the value of a field is such a path, or the values of one field given repeatedly, in any order. */
export function fieldsThrough(fields: readonly Field[], names: readonly string[]): boolean {
  // For each list a bit per name among its values, and one more for the name of a property.
  const lists = new Map<string, number>();
  const all = (2 << names.length) - 1;
  for (const { key, value } of fields) {
    if (textThrough(key, names) || textThrough(value, names)) return true;
    const index = names.indexOf(value);
    if (index === -1 && !isName(value)) continue;
    const list = listOf(key);
    const seen = (lists.get(list) ?? 0) | (1 << (index === -1 ? names.length : index));
    if (seen === all) return true;
    lists.set(list, seen);
  }
  return false;
}

/** Whether a line of `text`, which is neither JSON nor a form, holds such a path. */
export function linesThrough(text: string, names: readonly string[]): boolean {
  return text.split("\n").some((line) => textThrough(line.endsWith("\r") ? line.slice(0, -1) : line, names));
}
