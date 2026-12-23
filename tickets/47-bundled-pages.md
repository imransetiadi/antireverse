# 47. A page that a bundler made still works after Harden

**Status:** built 2026-12-23, D-309 to D-313.

**Goal:** what Harden writes runs in the browser as what it read. Slice 44 tried the packages on the systems and Node lines of customers and left the bundlers out. Tried now, with one small shop built by Vite, Webpack, Rspack, Rollup, esbuild and Parcel and opened in Chromium: with the Harden of 0.3.0 **none of the nine pages was right afterwards**. Every test of Harden until now imported one module into Node.

**What it found.** Each was seen in a browser or a test first, and is held by a test that failed before:

| Defect | Seen with | Correction |
|---|---|---|
| **A page of several scripts that are no modules stopped.** Such scripts share the names at their top. Harden gave each of them the decoder of its strings under the same name (`SyntaxError: Identifier '__ar_k' has already been declared`), and renamed the names that the next script uses (`greetCustomer is not defined`). | Webpack and Rspack (runtime, vendor and main chunk), scripts written by hand | The names at the top of a file that may be a classic script stay. Its decoder is inside a block, or has a name of the file's own |
| **Modules that import each other in a circle stopped** (`Cannot access '__ar_s0' before initialization`): a function of one runs before the top of its own file has, where the strings are decoded. | Rollup with chunks | The strings of such files stay plain, and the report says why |
| A string that began with a byte order mark lost it, as in `"\ufeffname,price"` for a CSV that Excel opens; half of a surrogate pair became `U+FFFD`. | every bundler | The decoder keeps the mark; a string that is not well formed stays plain |
| Code that only a classic script may hold was refused as a parse error: `with`, `010`, `<!--`, and `return` at the top of a `.cjs`. | scripts written by hand, older libraries | A file is parsed as it is loaded |
| A name that stands for two things got two names: `catch (e) { var e }`, a parameter that is there twice, a function declared in a block of a script that is not strict, and `__proto__` in `{ __proto__ }`. | found by comparing 72 odd scripts before and after | Such names stay |
| A component of JSX could get a small first letter, and is then an element of HTML. | read in the code | It keeps a capital |
| The literals of `import … with { type: "json" }` and `export { x as "a name" }` would have been replaced by a variable: a syntax error. | read in the code | They stay |
| Folders named `dist`, `build`, `.next` or `coverage` inside the bundle were left out without a word, so `out/static/build/*.js` went out unprotected. | read in the code | Told, with the number of scripts, and in `--json` (`left_out`) |
| A page that names the hash of its scripts (`integrity="sha384-…"`) loaded none of them after Harden. | every bundler with an SRI plugin | The run stops with exit 1 before anything is written, and names the script and the file with the hash |

**What was built**

1. `packages/harden/src/scripts.ts`: how each script is loaded. A module by its own syntax, by its name (`.mjs`), by the HTML of the bundle (`type="module"`, `modulepreload`, an import in a script of the page) or by an import of another file; a classic script when a page loads it as one; unknown otherwise, and then treated so that it works both ways. Also which files import each other in a circle.
2. `mangle.ts`, `strings.ts`, `engine.ts`, `babel.ts`: the corrections above.
3. `packages/harden/src/hashes.ts` and `cli.ts`: the stop on a hash of a script, and the folders that are left out.
4. `tools/sdk/compat/bundled.mjs` and the job "Bundled" in `compatibility.yml`: the packed Harden on what six bundlers make (nine builds), each page opened in Chromium before and after. The versions of the bundlers are in `tools/sdk/compat/bundlers.json`.
5. Version 0.3.1 with its section in `CHANGELOG.md`; `docs/harden.md` says where Harden stands in a build.

**Decisions (Jev)**

- The slice: `bundlers` 0.54 (confidence 0.45), over a word about an outdated Shield (0.32) and small debts (0.11). Low confidence; about the order only.
- Its cut: `breakage_first` 0.79 (0.75), over size and speed first (0.18): what breaks a page before what refuses a bundle.
- A file that may be a classic script: `safe_unless_known` 0.85 (0.82), over asking the owner of the bundle with an option.
- One-letter names of a minifier: `keep_short` 0.78 (0.74). Built in slice 48.
- A hash of a script in the bundle: `stop` 1.0 (1.0), over a warning and rewriting the hash.
- Strings in a circle of modules and in a worker made of text: `leave_plain_and_say` 0.91 (0.89), over a decoder that every function calls.
- The version: `v0_3_1` 0.67 (0.60), over 0.4.0 (0.14) and waiting (0.10).

No requirement contradicted.

**Honest limits**

- **Minified output is mostly not protected yet.** Harden gives names of two to five letters where the minifier gave one, the file grows past the size budget and is emitted unchanged, and where no file can hold the Canaries the run ends with exit 1. It also takes minutes for a megabyte. Both are slice 48. The compatibility job builds without the minifier for that reason.
- Next.js always minifies, so its output is refused for the reason above. With the budget lifted, the static export of Next 16.5.3 was tried once by hand: all 11 scripts changed, and the page hydrated, loaded its lazy chunk and said the same. It is not in the job.
- How a script is loaded is read from the bundle. A script tag that the server writes (a template, a CMS) is not seen: such a file counts as unknown and keeps the names at its top, which is safe. The other way round does not happen by a guess: a file is only a module when something in the bundle says so.
- An HTML file that loads `a.js` as a module while a page outside the bundle loads the same file as a classic script: Harden takes it for a module. An address that begins with `/` is matched by its end, because the folder that the bundle is served from is not known: `/shop/assets/app.js` is `assets/app.js` of the bundle.
- The worker made of text is recognised by two words in the file (`createObjectURL` and `Worker`). A function that is sent elsewhere as text (`fn.toString()` into an iframe or `new Function`) runs without the decoder; such a file needs `--map`.
- A hash that the server computes, or a `Content-Security-Policy` in its settings, is not in the bundle.
- The previous major version of each bundler, Guard through a bundler, and browsers other than Chromium are not tried.
- Which file gets the Canaries, the Clone Beacon and the marker is still the first by name, which may be a lazy chunk that few visitors load (slice 49).
