// Isomorphic: this module is safe for browsers. It must not import a Node built-in.

// What the operator `object_path` of a Virtual patch reads (slice 33d): does a text, a JSON value or a set of form
// fields hold a path that lodash (3.7.0 to 4.17.18: `set`, `update`, `zipObjectDeep` and the rest) follows through the
// given names and on to the name of a property? Shield has the same by hand (`object-path.ts` there).
//
// - lodash splits a text at `.`, `[` and `]`, and takes `["…"]` and `['…']` for one name, in which a backslash stands for
//   the character behind it. What is a quotation differs between its versions and with the parser that decoded the
//   text, and a quotation can hide a path. So none is read here: the names count wherever they stand between such marks,
//   and a text is read again with its escapes undone. That holds for every text that lodash follows; besides, it holds
//   for `['a.__proto__.x']`, one property with an odd name.
// - A path starts where the text, a line of it or a piece between double quotation marks does, or behind a mark.
// - Names compare exactly. What stands before them does not matter.
// - What follows must be the name of a property that a program could read (`isName`): of any other nobody gains
//   anything, and sentences about JavaScript are full of them.
// - A JSON list of two elements or more is a path itself, and so are the values of one form field given repeatedly.
// Each function costs time linear in its input. No regular expression runs on it.

/** One field of a query or a form, percent-decoded once, `+` a space. */
export interface Field {
  readonly key: string;
  readonly value: string;
}

const SPACE = 32;
const DOT = 46;
const OPEN = 91;
const CLOSE = 93;
const LOWER_U = 117;
/** What ends a name, besides the end of the text: the marks of a path, and what ends a line or a piece. */
const ENDS = '.[]"\n\r';
/** No name that a program reads holds one of these. White space is the rest of that. */
const NEVER = "()<>";
/** Nor is a name made of these alone: they end a sentence, a quotation or Markdown. */
const MARKS = ".[]}\"'`,;:!?\\*";
/** How often the escapes of a text are undone: JSON in JSON in JSON, and lodash's own. */
const UNDONE_MAX = 4;

const isMark = (code: number): boolean => code === DOT || code === OPEN || code === CLOSE;

/** The value of a hexadecimal digit, or -1. */
export function hexValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

/** "name", "marks" (nothing, or marks alone), or "other": it holds what no name does. */
function kindOfName(text: string): "name" | "marks" | "other" {
  let marks = 0;
  for (let at = 0; at < text.length; at++) {
    const char = text.charAt(at);
    if (text.charCodeAt(at) <= SPACE || NEVER.includes(char)) return "other";
    if (MARKS.includes(char)) marks += 1;
  }
  // A lone `*` is an entry that lists of permissions have.
  return marks < text.length || text === "*" ? "name" : "marks";
}

const isName = (text: string): boolean => kindOfName(text) === "name";

/** Whether a segment of a path can start at `at`. */
function startsAt(text: string, at: number): boolean {
  if (at === 0) return true;
  const before = text.charAt(at - 1);
  return ENDS.includes(before) || (before === "'" && text.charCodeAt(at - 2) === OPEN);
}

/** Where the text goes on behind the names, each with a mark behind it, when they start at `start`; else -1. */
function behindNames(text: string, start: number, names: readonly string[]): number {
  let at = start;
  for (const name of names) {
    if (!text.startsWith(name, at)) return -1;
    at += name.length;
    if (isQuote(text, at) && text.charCodeAt(at + 1) === CLOSE) at += 1;
    if (!isMark(text.charCodeAt(at))) return -1;
    // Empty segments are passed over, as lodash 3 does.
    while (isMark(text.charCodeAt(at))) at++;
    if (isQuote(text, at) && text.charCodeAt(at - 1) === OPEN) at += 1;
  }
  return at;
}

const isQuote = (text: string, at: number): boolean => text.charAt(at) === "'" || text.charAt(at) === '"';

/** Whether the name of a property follows at `at`, behind marks at most: `[".html"]` is one too. */
function nameFollows(text: string, at: number): boolean {
  let start = at;
  while (start < text.length) {
    let end = start;
    while (end < text.length && !ENDS.includes(text.charAt(end))) end++;
    const closed = text.charAt(end) === "]" && end > start && text.charAt(end - 1) === "'";
    const kind = kindOfName(text.slice(start, closed ? end - 1 : end));
    if (kind !== "marks") return kind === "name";
    // A line or a piece ends here.
    if (!isMark(text.charCodeAt(end))) return false;
    start = end + 1;
  }
  return false;
}

function pathThrough(text: string, names: readonly string[]): boolean {
  const first = names[0] as string;
  for (let at = text.indexOf(first); at !== -1; at = text.indexOf(first, at + 1)) {
    const behind = startsAt(text, at) ? behindNames(text, at, names) : -1;
    if (behind !== -1 && nameFollows(text, behind)) return true;
  }
  return false;
}

/** The text with each `\uXXXX` as its character and any other backslash dropped, the character behind it kept. */
function undone(text: string): string {
  let read = "";
  let copied = 0;
  for (let at = text.indexOf("\\"); at !== -1; at = text.indexOf("\\", Math.max(copied, at + 2))) {
    let value = text.charCodeAt(at + 1) === LOWER_U ? 0 : -1;
    for (let k = 2; k < 6 && value !== -1; k++) {
      const digit = hexValue(text.charCodeAt(at + k));
      value = digit === -1 ? -1 : value * 16 + digit;
    }
    read += text.slice(copied, at) + (value === -1 ? "" : String.fromCharCode(value));
    copied = value === -1 ? at + 1 : at + 6;
  }
  return read + text.slice(copied);
}

/** Whether the text holds such a path, as it is or with its escapes undone. */
export function textThrough(text: string, names: readonly string[]): boolean {
  let read = text;
  for (let times = 0; ; times++) {
    if (pathThrough(read, names)) return true;
    if (times === UNDONE_MAX || read.indexOf("\\") === -1) return false;
    read = undone(read);
  }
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
  // How many of the names the last elements were, in order.
  let passed = 0;
  return list.some((element) => {
    const segment = segmentOf(element);
    if (passed === names.length && isName(segment)) return true;
    if (segment === names[passed]) passed += 1;
    else passed = segment === names[0] ? 1 : 0;
    return false;
  });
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

/** A position in a list, or the `[]` that adds to one. */
function isIndex(name: string): boolean {
  for (let at = 0; at < name.length; at++) if (name.charCodeAt(at) < 48 || name.charCodeAt(at) > 57) return false;
  return true;
}

/**
 * The list that a field adds to, as qs reads its name: `path`, `[path]`, `path[]` and `path[0]` are one, and what is
 * not in brackets behind the first of them is dropped.
 */
function listOf(key: string): string {
  const names: string[] = [];
  let open = -1;
  for (let at = 0; at < key.length; at++) {
    const code = key.charCodeAt(at);
    if (code === OPEN) open = at;
    if (code !== CLOSE || open === -1) continue;
    if (names.length === 0 && open > 0) names.push(key.slice(0, open));
    names.push(key.slice(open + 1, at));
    open = -1;
  }
  if (names.length === 0) return key;
  while (names.length > 1 && isIndex(names[names.length - 1] as string)) names.pop();
  return names.join("][");
}

/** Whether the name or the value of a field is such a path, or the values of one field given repeatedly, in any order. */
export function fieldsThrough(fields: readonly Field[], names: readonly string[]): boolean {
  // The lists that hold the first name. The second loop sets a bit per name among the values of a list, and one for the
  // name of a property.
  const lists = new Map<string, number>();
  for (const { key, value } of fields) {
    if (textThrough(key, names) || textThrough(value, names)) return true;
    if (value === names[0]) lists.set(listOf(key), 0);
  }
  if (lists.size === 0) return false;
  const all = (2 << names.length) - 1;
  return fields.some(({ key, value }) => {
    const index = names.indexOf(value);
    if (index === -1 && !isName(value)) return false;
    const list = listOf(key);
    const seen = lists.get(list);
    if (seen === undefined) return false;
    // A name that comes a second time is the property.
    const now = seen | (1 << (index === -1 || (seen & (1 << index)) !== 0 ? names.length : index));
    lists.set(list, now);
    return now === all;
  });
}
