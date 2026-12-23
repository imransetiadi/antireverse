// A page can name the hash of each script that it loads (Subresource Integrity), and a browser does not run a script
// that has another. Bundlers write those hashes in the HTML, in an import map, or in the script that loads the lazy
// ones. Harden changes the scripts after that, so a page that was right would load nothing: the run stops instead
// (slice 47, Jev stop, 1.0). Angular's service worker keeps such a list too, of SHA-1 in `ngsw.json`.
//
// A hash is found however it is written: with character references (`&#43;` for `+`), with the escapes of a script
// or of JSON (`\u002b`, `\x2f`, `\/`), also escaped twice, and in the alphabet for addresses (`-` and `_`). In what a
// browser takes for a comment of a page it is none: it does not read it there.
import { createHash } from "node:crypto";
import { decodeReferences, withoutComments } from "./html.ts";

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
const INTEGRITY = /\bsha-?(?:256|384|512)-([A-Za-z\d+/_-]{43,})/gi;
const ALGORITHM = /sha-?(?:256|384|512)/i;
const SHA1 = /\b[\da-f]{40}\b/g;
// One backslash or several: JSON inside a string of a script is escaped twice. Also the old way to write a character
// by its number (`\53`), and a string that goes on in the next line.
const ESCAPE = /\\+(?:u00(2b|2f|3d)|u\{0*(2b|2f|3d)\}|x(2b|2f|3d)|0?(53|57|75)|(\/)|\r?\n)/gi;
const HTML_FILE = /\.x?html?$/i;

/** The text with `+`, `/` and `=` written as themselves. */
function plainly(text: string): string {
  const unescaped = text.includes("\\")
    ? text.replace(ESCAPE, (_all, a?: string, b?: string, c?: string, octal?: string, slash?: string) => {
        if (slash !== undefined) return "/";
        if (octal !== undefined) return String.fromCharCode(Number.parseInt(octal, 8));
        const hex = a ?? b ?? c;
        // Neither: the end of a line inside a string.
        return hex === undefined ? "" : String.fromCharCode(Number.parseInt(hex, 16));
      })
    : text;
  return decodeReferences(unescaped);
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
    // Most files hold no hash: those are not read twice. A name of an algorithm may be written with references too.
    if (!isList && !text.includes("&#") && !ALGORITHM.test(text)) continue;
    const read = plainly(HTML_FILE.test(namedIn) ? withoutComments(text) : text);
    const hashes = [...read.matchAll(INTEGRITY)].map(([, hash = ""]) => hash.replaceAll("-", "+").replaceAll("_", "/"));
    if (isList) hashes.push(...(text.match(SHA1) ?? []));
    for (const hash of hashes) {
      const script = scripts.get(hash);
      if (script !== undefined) stale.set(`${script}\0${namedIn}`, { script, namedIn });
    }
  }
  return [...stale.values()];
}
