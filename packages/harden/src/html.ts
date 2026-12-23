// Reading the HTML of a bundle as a browser's tokenizer does, as far as Harden needs it (slice 47): the start tags
// `script`, `link` and `base` with their attributes, and what a script holds. One pass from left to right; no step
// looks back or searches the same text twice, so a page of megabytes costs what its length costs.
//
// What a browser does not read as a tag is not one here: a comment, the text of `textarea`, `style`, `title`, `xmp`,
// `iframe`, `noembed`, `noframes` and `noscript` (scripting is on), everything after `plaintext`, the text of a script.
// A quote that is never closed takes the rest of the page with it, as it does in a browser.

export interface Tag {
  name: "script" | "link" | "base";
  /** By name in small letters; the first of a name counts. Character references are decoded. */
  attributes: ReadonlyMap<string, string>;
  /** A script only: the text between its tags. */
  body?: string;
}

const RAW_TEXT = new Set(["style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"]);
const isSpace = (char: string | undefined) =>
  char === " " || char === "\n" || char === "\t" || char === "\r" || char === "\f";
const isLetter = (char: string | undefined) => char !== undefined && /[a-z]/i.test(char);

const NAMED: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  plus: "+",
  sol: "/",
  equals: "=",
  period: ".",
  colon: ":",
  nbsp: "\u00a0",
};

/** `&#43;`, `&#x2B;` and the few names that an address or a hash is written with, as the characters they stand for. */
export function decodeReferences(text: string): string {
  if (!text.includes("&")) return text;
  return text.replace(/&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z]{2,6}));?/gi, (whole, decimal, hex, name) => {
    if (name !== undefined) return NAMED[name as string] ?? whole;
    const code = decimal !== undefined ? Number(decimal) : Number.parseInt(hex as string, 16);
    return code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : whole;
  });
}

interface Read {
  name: string;
  attributes: Map<string, string>;
  /** After the `>`. */
  end: number;
}

/** The tag whose name starts at `from`, or null when the page ends inside it. */
function readTag(text: string, from: number): Read | null {
  const length = text.length;
  let at = from;
  while (at < length && !isSpace(text[at]) && text[at] !== "/" && text[at] !== ">") at += 1;
  const name = text.slice(from, at).toLowerCase();
  const attributes = new Map<string, string>();
  for (;;) {
    while (at < length && (isSpace(text[at]) || text[at] === "/")) at += 1;
    if (at >= length) return null;
    if (text[at] === ">") return { name, attributes, end: at + 1 };
    const start = at;
    // A `=` in front belongs to the name.
    at += 1;
    while (at < length && !isSpace(text[at]) && text[at] !== "/" && text[at] !== ">" && text[at] !== "=") at += 1;
    const attribute = text.slice(start, at).toLowerCase();
    while (at < length && isSpace(text[at])) at += 1;
    let value = "";
    if (text[at] === "=") {
      at += 1;
      while (at < length && isSpace(text[at])) at += 1;
      if (at >= length) return null;
      const quote = text[at];
      if (quote === '"' || quote === "'") {
        const close = text.indexOf(quote, at + 1);
        if (close === -1) return null;
        value = text.slice(at + 1, close);
        at = close + 1;
      } else if (quote !== ">") {
        const first = at;
        while (at < length && !isSpace(text[at]) && text[at] !== ">") at += 1;
        value = text.slice(first, at);
      }
    }
    if (!attributes.has(attribute)) attributes.set(attribute, decodeReferences(value));
  }
}

/** Where the text of a script that starts at `from` ends: at its end tag, which `<!-- <script>` can hide. */
function scriptEnd(text: string, from: number): number {
  const mark = /<!--|-->|<\/?script(?=[\t\n\f\r />])/gi;
  mark.lastIndex = from;
  // 0: script text. 1: after `<!--`. 2: after `<!--` and `<script`, where `</script` does not end the script.
  let state = 0;
  for (let found = mark.exec(text); found !== null; found = mark.exec(text)) {
    const what = found[0].toLowerCase();
    if (what === "<!--") {
      const after = text.slice(found.index + 4, found.index + 6);
      if (state === 0 && !after.startsWith(">") && after !== "->") state = 1;
    } else if (what === "-->") state = 0;
    else if (what === "<script") {
      if (state === 1) state = 2;
    } else if (state === 2) state = 1;
    else return found.index;
  }
  return text.length;
}

/** Where a comment that starts at `from` (at its `<!--`) ends: after its `-->`, or at the end of the page. */
function commentEnd(text: string, from: number): number {
  if (text.startsWith(">", from + 4)) return from + 5;
  if (text.startsWith("->", from + 4)) return from + 6;
  const end = /--!?>/g;
  end.lastIndex = from + 4;
  const found = end.exec(text);
  return found === null ? text.length : found.index + found[0].length;
}

/** Walks the page: `tag` for each `script`, `link` and `base`, `comment` for each comment (from, to). */
function walk(text: string, on: { tag?: (tag: Tag) => void; comment?: (from: number, to: number) => void }): void {
  const length = text.length;
  let at = 0;
  while (at < length) {
    const open = text.indexOf("<", at);
    if (open === -1) return;
    const next = text[open + 1];
    if (text.startsWith("!--", open + 1)) {
      at = commentEnd(text, open);
      on.comment?.(open, at);
    } else if (next === "!" || next === "?" || (next === "/" && !isLetter(text[open + 2]))) {
      // `<!doctype>`, `<?xml?>`, `</>`: to the next `>`.
      const close = text.indexOf(">", open + 1);
      if (close === -1) return;
      at = close + 1;
    } else if (next === "/") {
      const tag = readTag(text, open + 2);
      if (tag === null) return;
      at = tag.end;
    } else if (!isLetter(next)) at = open + 1;
    else {
      const tag = readTag(text, open + 1);
      if (tag === null) return;
      at = tag.end;
      if (tag.name === "plaintext") return;
      if (tag.name === "script") {
        const end = scriptEnd(text, at);
        on.tag?.({ name: "script", attributes: tag.attributes, body: text.slice(at, end) });
        at = end;
      } else if (RAW_TEXT.has(tag.name)) {
        const close = new RegExp(`</${tag.name}(?=[\\t\\n\\f\\r />])`, "gi");
        close.lastIndex = at;
        const found = close.exec(text);
        if (found === null) return;
        at = found.index;
      } else if (tag.name === "link" || tag.name === "base") on.tag?.({ name: tag.name, attributes: tag.attributes });
    }
  }
}

/** The `script`, `link` and `base` tags of a page, in their order. */
export function tagsOf(text: string): Tag[] {
  const tags: Tag[] = [];
  walk(text, { tag: (tag) => void tags.push(tag) });
  return tags;
}

/** The page without its comments: what a browser does not read is no hash and no address. */
export function withoutComments(text: string): string {
  const kept: string[] = [];
  let from = 0;
  walk(text, {
    comment: (start, end) => {
      kept.push(text.slice(from, start));
      from = end;
    },
  });
  kept.push(text.slice(from));
  return kept.join("");
}
