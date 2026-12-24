// Pass 3 — the opt-in integrity self-check (`--integrity`, never in a default profile).
//
// It wraps ALREADY-BUNDLED, non-ESM output: the protected code is embedded as a string, a hash of it is
// computed at build time, and the wrapper recomputes that hash at run time and refuses to run the payload if
// it no longer matches. A one-byte change to the embedded region trips it. It works by `eval`-ing the
// payload, which CANNOT execute `import`/`export`, so ESM input is refused with a clear error — bundle first.
//
// Honest limits (documented so no one over-trusts it): this is a tamper *signal*, not tamper-proofing. An
// attacker who controls the runtime can delete the check, stub the hash, or run the payload directly; the
// embedded hash is not a signature. It roughly doubles the file's size. It belongs after bundling, as the
// last step, guarded behind `--integrity`.
import { parse } from "@babel/parser";
import _traverse from "@babel/traverse";
import type { File } from "@babel/types";
import { noteStackOverflow } from "../stack.ts";

const traverse = _traverse as unknown as typeof import("@babel/traverse").default;

/** FNV-1a (32-bit) over UTF-16 code units, as hex. Pure, dependency-free — the same function runs at runtime. */
function tinyHash(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
    h >>>= 0;
  }
  return (h >>> 0).toString(16);
}

/**
 * True when the script uses the name `await` and declares it nowhere. `await (x)`, `await [x]` and `await +x` read as
 * a script too, as a call, an index or a sum of that name: such a file is a module that awaits at its top (the third
 * review of slice 47: it was wrapped, and its page stopped with "await is not defined"). A module cannot declare the
 * name at all, so a file that does, anywhere, is a script (the fourth review: asked scope by scope, a function in a
 * block was not seen). A classic script that means a name of another script by it is refused as well, which is loud
 * and costs a rename (Jev undeclared_await_refused, 0.55 at confidence 0.48, over letting a script that a page is
 * seen to load as a classic one through, 0.41).
 */
function awaitsAsAName(ast: File): boolean {
  let used = false;
  let declared = false;
  traverse(ast, {
    noScope: true,
    Identifier(path) {
      if (path.node.name !== "await") return;
      const { parent } = path;
      const isLabel =
        (parent.type === "LabeledStatement" ||
          parent.type === "BreakStatement" ||
          parent.type === "ContinueStatement") &&
        parent.label === path.node;
      const declares: boolean = isLabel || path.isBindingIdentifier();
      if (declares) {
        declared = true;
        path.stop();
      } else if (path.isReferencedIdentifier()) used = true;
    },
  });
  return used && !declared;
}

/**
 * True when only a module can run `code`: it has `import` or `export`, awaits at its top, or asks for `import.meta`.
 * `eval` runs none of these (the second review of slice 47: such a file was wrapped, and its page stopped). `path`: the
 * name of the text, for the list of stack.ts.
 */
export function containsEsm(code: string, path = ""): boolean {
  const words = /(^|[\s;}])(import|export)\b/;
  try {
    let script: File;
    try {
      // What a script may hold, a wrapper can run: `with`, `010`, `import()`.
      script = parse(code, { sourceType: "script" });
    } catch (error) {
      if (error instanceof RangeError) throw error;
      try {
        parse(code, { sourceType: "module" });
        return true;
      } catch (again) {
        if (again instanceof RangeError) throw again;
        // It will not parse either way: fall back to a conservative textual check.
        return words.test(code);
      }
    }
    return awaitsAsAName(script);
  } catch (error) {
    // A text too deep to read or to walk (thousands of `+` in a row; the fourth review: it was taken for a module):
    // what its words say. It is counted: on a larger stack it is read (slice 48c).
    noteStackOverflow(error, path);
    return words.test(code) || /\bawait\b/.test(code);
  }
}

/**
 * Wraps bundled, non-ESM `code` in the integrity self-check. Throws on ESM input (the CLI turns this into a
 * message). The output is deterministic for a given input.
 *
 * `module` (slice 47): the page loads the file as a module, so its names are its own, and `this` at its top is
 * undefined. The payload then runs in a strict function of its own (Jev function_wrapper, 0.86); without it what it
 * declares would be names of the whole page, and two such files, with the short names that Harden gives, would call
 * each other's functions. (A module is strict anyway.)
 */
export function applyIntegrity(code: string, options: { module?: boolean; path?: string } = {}): string {
  if (containsEsm(code, options.path)) {
    throw new Error(
      "harden: --integrity needs already-bundled, non-ESM code (no import/export, no top-level await, no import.meta). Bundle the output first, then apply integrity.",
    );
  }
  // A `#!` line is a comment only where a text begins: it goes in front of the wrapper, where a command needs it too
  // (the review of slice 53c, Jev line_in_front_of_the_wrapper, 0.80). It is outside the hash: it is no code.
  const hashbang = /^#!.*/.exec(code)?.[0] ?? "";
  const body = code.slice(hashbang.length);
  const run = options.module === true ? `(function(){"use strict";\n${body}\n}).call(void 0);` : body;
  const expected = tinyHash(run);
  const payload = JSON.stringify(run);
  return `${hashbang === "" ? "" : `${hashbang}\n`}(function(){
function __h(s){let h=0x811c9dc5;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,0x01000193);h>>>=0;}return (h>>>0).toString(16);}
var __payload=${payload};
if(__h(__payload)!==${JSON.stringify(expected)}){throw new Error("[antireverse] integrity check failed: the protected code was modified after build");}
(0,eval)(__payload);
})();
`;
}

export { tinyHash };
