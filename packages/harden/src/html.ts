// Reading the HTML of a bundle as a browser's tokenizer does, as far as Harden needs it (slice 47): the start tags
// `script`, `link` and `base` with their attributes, and what a script holds. One pass from left to right; no step
// looks back or searches the same text twice, so a page of megabytes costs what its length costs.
//
// What a browser does not read as a tag is not one here: a comment, the text of `textarea`, `style`, `title`, `xmp`,
// `iframe`, `noembed`, `noframes` and `noscript` (scripting is on), everything after `plaintext`, the text of a script.
// A quote that is never closed takes the rest of the page with it, as it does in a browser.
//
// A picture (`<svg>`) or a formula (`<math>`) in the page is read by other rules, and the second review of slice 47
// showed what it costs to ignore them: there `title`, `style` and the like are ordinary elements, a tag may close
// itself, and `<![CDATA[ ]]>` is text. A tag of HTML (`<div>`, `<p>`, …) ends the picture. What stands inside a
// picture, a formula or a `<template>` is marked `apart`: a browser does not run it as it runs a script of the page.
// The places where HTML starts again inside a picture (`<foreignObject>`) are not followed; see `anywhere` below for
// why a mistake here cannot cost a page.

export interface Tag {
  name: "script" | "link" | "base";
  /** By name in small letters; the first of a name counts. Character references are decoded. */
  attributes: ReadonlyMap<string, string>;
  /** A script only: the text between its tags. */
  body?: string;
  /** A script that is never closed: a browser does not run its text. */
  open?: true;
  /** Inside a picture, a formula or a template. */
  apart?: true;
}

const RAW_TEXT = new Set(["style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"]);
/** The start tags that end a picture or a formula (HTML, "The rules for parsing tokens in foreign content"). */
const ENDS_A_PICTURE = new Set(
  "b big blockquote body br center code dd div dl dt em embed h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var".split(
    " ",
  ),
);
const isSpace = (char: string | undefined) =>
  char === " " || char === "\n" || char === "\t" || char === "\r" || char === "\f";
const isLetter = (char: string | undefined) => char !== undefined && /[a-z]/i.test(char);

// The names of HTML for the characters of ASCII, which is what an address and a hash are written with. They are
// written exactly so: `&Tab;` is one, `&tab;` is none.
const NAMED: Readonly<Record<string, string>> = {
  amp: "&",
  AMP: "&",
  lt: "<",
  LT: "<",
  gt: ">",
  GT: ">",
  quot: '"',
  QUOT: '"',
  apos: "'",
  plus: "+",
  sol: "/",
  equals: "=",
  period: ".",
  colon: ":",
  nbsp: "\u00a0",
  Tab: "\t",
  NewLine: "\n",
  excl: "!",
  num: "#",
  dollar: "$",
  percnt: "%",
  lpar: "(",
  rpar: ")",
  ast: "*",
  midast: "*",
  comma: ",",
  semi: ";",
  quest: "?",
  commat: "@",
  lsqb: "[",
  lbrack: "[",
  bsol: "\\",
  rsqb: "]",
  rbrack: "]",
  Hat: "^",
  lowbar: "_",
  UnderBar: "_",
  grave: "`",
  lcub: "{",
  lbrace: "{",
  verbar: "|",
  vert: "|",
  rcub: "}",
  rbrace: "}",
};

/** `&#43;`, `&#x2B;` and the names that an address or a hash is written with, as the characters they stand for. */
export function decodeReferences(text: string): string {
  if (!text.includes("&")) return text;
  return text.replace(
    /&(?:#0*(\d{1,7})(?!\d)|#x0*([\da-f]{1,6})(?![\da-f])|([a-z]{2,8}));?/gi,
    (whole, decimal, hex, name) => {
      if (name !== undefined) return Object.hasOwn(NAMED, name as string) ? (NAMED[name as string] as string) : whole;
      const code = decimal !== undefined ? Number(decimal) : Number.parseInt(hex as string, 16);
      return code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : whole;
    },
  );
}

/** No script tag has so many attributes; a text that is no tag may seem to. */
const MOST_ATTRIBUTES = 40;

interface Read {
  name: string;
  attributes: Map<string, string>;
  /** After the `>`. */
  end: number;
  /** It ends in `/>`. */
  closed: boolean;
}

/**
 * The tag whose name starts at `from`, or null when the page ends inside it. `anywhere`: the tag is read wherever it
 * stands (see `anywhere` below); it then ends at the next `<` too and after forty attributes, and what was read until
 * there counts, so that a page of tags that never end is not read once for each of them.
 */
function readTag(text: string, from: number, anywhere = false): Read | null {
  const length = text.length;
  let at = from;
  const ends = (char: string | undefined) => char === ">" || (anywhere && char === "<");
  while (at < length && !isSpace(text[at]) && text[at] !== "/" && !ends(text[at])) at += 1;
  const name = text.slice(from, at).toLowerCase();
  const attributes = new Map<string, string>();
  let read = 0;
  for (;;) {
    let slash = false;
    while (at < length && (isSpace(text[at]) || text[at] === "/")) {
      slash = text[at] === "/";
      at += 1;
    }
    if (at >= length) return anywhere ? { name, attributes, end: at, closed: false } : null;
    if (ends(text[at])) return { name, attributes, end: text[at] === ">" ? at + 1 : at, closed: slash };
    if (anywhere && read >= MOST_ATTRIBUTES) return { name, attributes, end: at, closed: false };
    read += 1;
    const start = at;
    // A `=` in front belongs to the name.
    at += 1;
    while (at < length && !isSpace(text[at]) && text[at] !== "/" && !ends(text[at]) && text[at] !== "=") at += 1;
    const attribute = text.slice(start, at).toLowerCase();
    while (at < length && isSpace(text[at])) at += 1;
    let value = "";
    if (text[at] === "=") {
      at += 1;
      while (at < length && isSpace(text[at])) at += 1;
      if (at >= length) return anywhere ? { name, attributes, end: at, closed: false } : null;
      const quote = text[at];
      if (quote === '"' || quote === "'") {
        const close = text.indexOf(quote, at + 1);
        if (close === -1) return anywhere ? { name, attributes, end: length, closed: false } : null;
        value = text.slice(at + 1, close);
        at = close + 1;
      } else if (quote !== ">") {
        const first = at;
        while (at < length && !isSpace(text[at]) && !ends(text[at])) at += 1;
        value = text.slice(first, at);
      }
    }
    if (!attributes.has(attribute)) attributes.set(attribute, decodeReferences(value));
  }
}

/** Where the text of a script that starts at `from` ends: at its end tag, which `<!-- <script>` can hide; or -1. */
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
  return -1;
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

/**
 * Walks the page: `tag` for each `script`, `link` and `base`, `comment` for each comment (from, to). `flat`: as if the
 * page held no picture and no formula, which is how a browser reads the HTML inside the title or the foreignObject
 * of one.
 */
function walk(
  text: string,
  on: { tag?: (tag: Tag) => void; comment?: (from: number, to: number) => void },
  flat = false,
): void {
  const length = text.length;
  let at = 0;
  // How deep in pictures and formulas, and in templates.
  let picture = 0;
  let template = 0;
  const marked = (tag: Tag): Tag => (picture > 0 || template > 0 ? { ...tag, apart: true } : tag);
  while (at < length) {
    const open = text.indexOf("<", at);
    if (open === -1) return;
    const next = text[open + 1];
    if (text.startsWith("!--", open + 1)) {
      at = commentEnd(text, open);
      on.comment?.(open, at);
    } else if (picture > 0 && text.startsWith("![CDATA[", open + 1)) {
      // Text of the picture, whatever it holds.
      const close = text.indexOf("]]>", open + 9);
      if (close === -1) return;
      at = close + 3;
    } else if (next === "/" && text[open + 2] === ">") {
      // `</>` is nothing at all.
      at = open + 3;
      on.comment?.(open, at);
    } else if (next === "!" || next === "?" || (next === "/" && !isLetter(text[open + 2]))) {
      // `<!doctype>`, `<?xml?>`, `</ >`: what a browser takes for a comment, to the next `>`.
      const close = text.indexOf(">", open + 1);
      if (close === -1) return;
      at = close + 1;
      on.comment?.(open, at);
    } else if (next === "/") {
      const tag = readTag(text, open + 2);
      if (tag === null) return;
      at = tag.end;
      if ((tag.name === "svg" || tag.name === "math") && picture > 0) picture -= 1;
      // Two end tags end a picture as the start tags of HTML do (the third review of slice 47).
      else if ((tag.name === "p" || tag.name === "br") && picture > 0) picture = 0;
      else if (tag.name === "template" && template > 0) template -= 1;
    } else if (!isLetter(next)) at = open + 1;
    else {
      const tag = readTag(text, open + 1);
      if (tag === null) return;
      at = tag.end;
      const { name, attributes } = tag;
      if (picture > 0) {
        const ofHtml =
          ENDS_A_PICTURE.has(name) ||
          (name === "font" && ["color", "face", "size"].some((attribute) => attributes.has(attribute)));
        if (!ofHtml) {
          if ((name === "svg" || name === "math") && !tag.closed) picture += 1;
          else if (name === "script" && tag.closed) on.tag?.(marked({ name, attributes }));
          else if (name === "script") {
            // Its text is read by the rules of the picture; that it ends at its end tag is near enough.
            const close = /<\/script(?=[\t\n\f\r />])/gi;
            close.lastIndex = at;
            const end = close.exec(text)?.index ?? -1;
            on.tag?.(marked({ name, attributes, body: text.slice(at, end === -1 ? length : end) }));
            if (end === -1) return;
            at = end;
          } else if (name === "link" || name === "base") on.tag?.(marked({ name, attributes }));
          continue;
        }
        picture = 0;
      }
      if (name === "plaintext") return;
      if ((name === "svg" || name === "math") && !tag.closed && !flat) picture = 1;
      else if (name === "template") template += 1;
      else if (name === "script") {
        const end = scriptEnd(text, at);
        if (end === -1) {
          on.tag?.(marked({ name, attributes, body: text.slice(at), open: true }));
          return;
        }
        on.tag?.(marked({ name, attributes, body: text.slice(at, end) }));
        at = end;
      } else if (RAW_TEXT.has(name)) {
        const close = new RegExp(`</${name}(?=[\\t\\n\\f\\r />])`, "gi");
        close.lastIndex = at;
        const found = close.exec(text);
        if (found === null) return;
        at = found.index;
      } else if (name === "link" || name === "base") on.tag?.(marked({ name, attributes }));
    }
  }
}

/** The `script`, `link` and `base` tags of a page, in their order. */
export function tagsOf(text: string): Tag[] {
  const tags: Tag[] = [];
  walk(text, { tag: (tag) => void tags.push(tag) });
  return tags;
}

/**
 * Every `<script` and `<base` in the text, wherever it stands: in a comment, in a title, in the text of another
 * script. No state is kept, so no mistake about where a text ends can hide one. This is for the signs that may be
 * taken liberally (a classic script: Jev liberal_classic_scan_plus_foreign_tracking, 0.92), never for a sign of a
 * module. One pass: a tag is read to its `>` or to the next `<`.
 */
export function anywhere(text: string): Tag[] {
  const tags: Tag[] = [];
  const start = /<(script|base)(?=[\t\n\f\r />])/gi;
  for (let found = start.exec(text); found !== null; found = start.exec(text)) {
    const tag = readTag(text, found.index + 1, true);
    if (tag === null) break;
    tags.push({ name: (found[1] as string).toLowerCase() as "script" | "base", attributes: tag.attributes });
  }
  return tags;
}

/** The page without its comments: what a browser does not read is no hash and no address. */
export function withoutComments(text: string, flat = false): string {
  const kept: string[] = [];
  let from = 0;
  walk(
    text,
    {
      comment: (start, end) => {
        kept.push(text.slice(from, start));
        from = end;
      },
    },
    flat,
  );
  kept.push(text.slice(from));
  return kept.join("");
}
