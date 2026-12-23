// A page can name the hash of each script that it loads (Subresource Integrity), and a browser does not run a script
// that has another. Bundlers write those hashes in the HTML, in an import map, or in the script that loads the lazy
// ones. Harden changes the scripts after that, so a page that was right would load nothing: the run stops instead
// (slice 47, Jev stop, 1.0). Angular's service worker keeps such a list too, of SHA-1 in `ngsw.json`.
import { createHash } from "node:crypto";

export interface StaleHash {
  /** The script that Harden changes. */
  script: string;
  /** The file of the bundle that holds the hash of the script as it was. */
  namedIn: string;
}

// `sha384-…`, also where JSON or a script writes `/` as `\/` or `/`.
const INTEGRITY = /\bsha(?:256|384|512)-((?:[A-Za-z\d+/]|\\\/|\\u002f){43,}={0,2})/gi;
const SHA1 = /\b[\da-f]{40}\b/g;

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
  for (const { path: namedIn, text } of texts) {
    const hashes = [...text.matchAll(INTEGRITY)].map(([, hash = ""]) =>
      hash.replace(/\\u002f|\\\//gi, "/").replace(/=+$/, ""),
    );
    if (/(?:^|\/)ngsw\.json$/.test(namedIn)) hashes.push(...(text.match(SHA1) ?? []));
    for (const hash of hashes) {
      const script = scripts.get(hash);
      if (script !== undefined) stale.set(`${script}\0${namedIn}`, { script, namedIn });
    }
  }
  return [...stale.values()];
}
