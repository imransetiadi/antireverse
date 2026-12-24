// A page can name the hash of each script that it loads (Subresource Integrity), and a browser does not run a script
// that has another. Bundlers write those hashes in the HTML, in an import map, or in the script that loads the lazy
// ones. Harden changes the scripts after that, so a page that was right would load nothing: the run stops instead
// (slice 47, Jev stop, 1.0). Angular's service worker keeps such a list too, of SHA-1 in `ngsw.json`.
//
// A hash is found however it is written: with character references (`&#43;` for `+`), with the escapes of a script
// or of JSON (`\u002b`, `\x2f`, `\/`), also escaped twice, and in the alphabet for addresses (`-` and `_`). Also in a
// comment of a page: three reviews each found a page where Harden took live markup for a comment, and what a browser
// takes for one cannot be told without building its tree. A stop for a hash that no browser reads is loud and names
// the file; a missed one is a page that loads nothing (Jev comments_hide_nothing, 0.88).
import { createHash } from "node:crypto";
import { decodeReferences } from "./html.ts";

export interface StaleHash {
  /** The script that Harden changes. */
  script: string;
  /** The file of the bundle that holds the hash of the script as it was. */
  namedIn: string;
}

// `sha-384` is the older spelling, which Chromium still enforces. Capitals: Chromium 158 ignores `SHA384-`, but the
// standard says that a name counts when its ASCII lowercase is one of the three, so a browser that follows it refuses
// the script. A stop for a hash that one browser ignores is loud and costs a rename; the other mistake is a page that
// loads nothing (the second review of slice 47; Jev gave no clear answer here, 0.16, and the standard decides).
//
// No word has to start at the name (the third review): after `\u0022`, which is how .NET, PHP and Go write a
// quotation mark in JSON, after `\n`, an underscore or `%22`, the hash follows a letter or a digit. What comes after
// the name is taken by the length that the algorithm's hash has, and only the hash of a script of the bundle stops
// the run, so nothing is found by chance (Jev no_boundary_exact_length, 0.98).
//
// `sha-256=:` is how a header writes a digest (slice 53a): Chromium refuses a file that has another than its
// `Unencoded-Digest` says, and hosts read such headers from a file of the bundle (`_headers`).
const INTEGRITY = /sha-?(256|384|512)(?:-|=:)/gi;
const LENGTH: Readonly<Record<string, number>> = { "256": 43, "384": 64, "512": 86 };
const ALGORITHM = /sha-?(?:256|384|512)/i;
const SHA1 = /\b[\da-f]{40}\b/g;
// Every escape is read, not a list of characters (the fourth review: Django writes the dash of `sha384-` as `\u002D`;
// Jev decode_every_escape, 0.91): a character by its number in each way that a script has, a sign behind a backslash,
// a string that goes on in the next line, and a character of an address (`%2B`). One backslash or several: JSON
// inside a string of a script is escaped twice. A row of backslashes is read once, from its start: read from each of
// them, 400,000 in a row took two minutes.
const ESCAPE =
  /(?<!\\)\\+(?:u([\da-f]{4})|u\{0*([\da-f]{1,6})\}|x([\da-f]{2})|([0-3][0-7]{2}|[0-7]{1,2})|([-+/=_])|\r?\n)|%([2-7][\da-f])/gi;

/** The text with every character that is written as an escape or as a reference written as itself. */
function plainly(text: string): string {
  const unescaped =
    text.includes("\\") || text.includes("%")
      ? text.replace(
          ESCAPE,
          (all: string, a?: string, b?: string, c?: string, octal?: string, sign?: string, percent?: string) => {
            if (sign !== undefined) return sign;
            if (octal !== undefined) return String.fromCharCode(Number.parseInt(octal, 8));
            const hex = a ?? b ?? c ?? percent;
            // Neither: the end of a line inside a string.
            if (hex === undefined) return "";
            const code = Number.parseInt(hex, 16);
            return code > 0x10ffff ? all : String.fromCodePoint(code);
          },
        )
      : text;
  // Twice: a page inside an attribute of a page (`srcdoc`) writes its references with references.
  const once = decodeReferences(unescaped);
  return once === unescaped ? once : decodeReferences(once);
}

/** The hashes in `texts` that are of a script in its form before (`originals`), where `written` has it in another. */
export function staleHashes(
  originals: Readonly<Record<string, string>>,
  written: Readonly<Record<string, string>>,
  texts: ReadonlyArray<{ path: string; text: string }>,
): StaleHash[] {
  const scripts = new Map<string, string>();
  for (const [path, code] of Object.entries(originals)) {
    if (written[path] === code) continue;
    for (const kind of ["sha256", "sha384", "sha512"]) {
      scripts.set(createHash(kind).update(code).digest("base64").replace(/=+$/, ""), path);
    }
    scripts.set(createHash("sha1").update(code).digest("hex"), path);
  }
  const stale = new Map<string, StaleHash>();
  if (scripts.size === 0) return [];
  for (const { path: namedIn, text } of texts) {
    const isList = /(?:^|\/)ngsw\.json$/.test(namedIn);
    // Most files hold no hash: those are not read twice. The name of the algorithm may be written with references or
    // with escapes too, as javascript-obfuscator writes every string (slice 53a).
    if (!isList && !/[&\\%]/.test(text) && !ALGORITHM.test(text)) continue;
    const found = (hash: string) => {
      const script = scripts.get(hash);
      if (script !== undefined) stale.set(`${script}\0${namedIn}`, { script, namedIn });
    };
    const plain = plainly(text);
    for (const name of plain.matchAll(INTEGRITY)) {
      const from = name.index + name[0].length;
      const hash = plain.slice(from, from + (LENGTH[name[1] as string] as number));
      found(hash.replaceAll("-", "+").replaceAll("_", "/"));
    }
    // One by one: a list of 130,000 hashes, spread into one call, was more than the stack holds.
    if (isList) for (const [hash] of text.matchAll(SHA1)) found(hash);
  }
  return [...stale.values()];
}
