// A page can name the hash of each script that it loads (Subresource Integrity), and a browser does not run a script
// that has another. Bundlers write those hashes in the HTML, in an import map, or in the script that loads the lazy
// ones. Harden changes the scripts after that, so a page that was right would load nothing: the run stops instead
// (slice 47, Jev stop, 1.0). Angular's service worker keeps such a list too, of SHA-1 in `ngsw.json`.
//
// A hash is found however it is written: with character references (`&#43;` for `+`), with the escapes of a script
// or of JSON (`\u002b`, `\x2f`, `\/`), and in the alphabet for addresses (`-` and `_`). In a comment of a page it is
// none: a browser does not read it there.
import { createHash } from "node:crypto";
import { decodeReferences, withoutComments } from "./html.ts";

export interface StaleHash {
  /** The script that Harden changes. */
  script: string;
  /** The file of the bundle that holds the hash of the script as it was. */
  namedIn: string;
}

const INTEGRITY = /\bsha(?:256|384|512)-([A-Za-z\d+/_-]{43,})/gi;
const SHA1 = /\b[\da-f]{40}\b/g;
const ESCAPE = /\\(?:u00(2b|2f|3d)|u\{0*(2b|2f|3d)\}|x(2b|2f|3d)|(\/))/gi;
const HTML_FILE = /\.x?html?$/i;

/** The text with `+`, `/` and `=` written as themselves. */
function plainly(text: string): string {
  const unescaped = text.includes("\\")
    ? text.replace(ESCAPE, (_all, a?: string, b?: string, c?: string) =>
        a === undefined && b === undefined && c === undefined
          ? "/"
          : String.fromCharCode(Number.parseInt((a ?? b ?? c) as string, 16)),
      )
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
    if (!isList && !/sha(?:256|384|512)/i.test(text)) continue;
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
