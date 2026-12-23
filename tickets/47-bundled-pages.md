# 47. A page that a bundler made still works after Harden

**Status:** built 2026-12-23, D-309 to D-313; corrected after its independent review the same day, D-315 to D-319.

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
| The literal of `export { x as "a name" }` was replaced by a variable, so the export went out under another name (`__ar_s5`) without a word. That of `import … with { type: "json" }` made the whole file go out unprotected, reported as a parse error. | read in the code, then run with 0.3.0 | They stay |
| Folders named `dist`, `build`, `.next` or `coverage` inside the bundle were left out without a word, so `out/static/build/*.js` went out unprotected. | read in the code | Told, with the number of scripts, and in `--json` (`left_out`) |
| A page that names the hash of its scripts (`integrity="sha384-…"`) loaded none of them after Harden. | every bundler with an SRI plugin | The run stops with exit 1 before anything is written, and names the script and the file with the hash |

**What was built**

1. `packages/harden/src/scripts.ts`: how each script is loaded. A module by its own syntax, by its name (`.mjs`), by the HTML of the bundle (`type="module"`, `modulepreload`, an import in a script of the page) or by an import of another file; a classic script when a page loads it as one; unknown otherwise, and then treated so that it works both ways. Also which files import each other in a circle, which may be in one that cannot be seen, and which run in a worklet. `packages/harden/src/html.ts` reads the tags of a page as a browser does, in one pass.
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
- An HTML file that loads `a.js` as a module while a page outside the bundle loads the same file as a classic script: Harden takes it for a module. The folder that the bundle is served from is not known: `/assets/app.js` is taken for `assets/app.js` of the bundle, and `/shop/assets/app.js` only when a second file is addressed through `/shop/` too. With one file addressed that way the file counts as unknown and keeps the names at its top.
- The worker made of text is recognised by two words in the file (`createObjectURL` and `Worker`). A function that such a file takes from *another* file is protected there and does not run in the worker: Harden says so for the file that makes the worker, and cannot tell which other file it is. A function that is sent elsewhere as text (`fn.toString()` into an iframe or `new Function`) runs without the decoder. Such files need `--map`.
- A module that exports and imports a file of the site that is not in the bundle keeps its strings plain, although most such files never import it back. A bare name that no import map of the bundle resolves counts as a package, which does not import back: a map that the server writes (Rails) can make that wrong, and then a circle through it is not seen.
- Which importer a scope of an import map is for is not weighed: every table counts, so a file may be taken for part of a circle that a browser would not close. That costs string encryption for the file, not the page.
- Two scripts of a page that give one name to different things are not compared across files. A script that declares `function atob` at its top changes it for the whole page; only its own strings stay plain.
- A hash that the server computes, or a `Content-Security-Policy` in its settings, is not in the bundle.
- The previous major version of each bundler, Guard through a bundler, and browsers other than Chromium are not tried.
- Which file gets the Canaries, the Clone Beacon and the marker is still the first by name, which may be a lazy chunk that few visitors load (slice 49).

**The independent review (2026-12-23), and what was corrected**

The reviewer worked in a checkout of its own, from the commit and the ticket, and ran what it reports. Eleven findings, every one reproduced here by a test that failed first.

| # | Finding | Weight | Correction |
|---|---|---|---|
| 1 | **A classic script was taken for a module on a guess**, and the page broke: an address of another site, of another folder or under `<base href>` that only ended like a file of the bundle; a tag in a comment, a `<textarea>`, a style sheet or the text of a script. | high | A module only when an address leads to exactly one file. `/` is taken for the bundle's folder, any other folder or site when two different files are addressed through it (Jev `root_or_confirmed`). Any sign of a classic script wins. `html.ts` reads tags as a browser does |
| 2 | Reading a long page took minutes: 202 s for five pages of comments and tags that do not end (a quadratic search). | medium | One pass over the text; the same pages take 0.13 s |
| 3 | A hash of a script was not found when it was written with character references, with escapes, or in the alphabet for addresses, and one in a comment stopped the run for nothing. | medium | Read however it is written; a comment of a page is left out |
| 4 | A file that declares `atob`, `Uint8Array` or `TextDecoder` at its top handed its own to the decoder and stopped at load. In 0.3.0 that name was renamed first. | medium | The decoder asks `globalThis` (Jev `globalthis_when_shadowed`); where that cannot help, the strings of the file stay plain (Jev `plain_with_reason`) |
| 5 | A script that runs in a worklet stopped: there is no `atob` and no `TextDecoder` there. | medium | Its strings stay plain; a worklet is the file that registers a processor, the file given to `addModule`, and what they import |
| 6 | The check of nine bundlers copied the built page first and let Harden write over it, so a Harden that wrote nothing passed; an error that held "404" was dropped. | medium | Only what is no script is copied, every script must be written and changed, no error is dropped. Red with a package that writes nothing |
| 7 | A circle of imports that closes through an import map, or through a script that Harden leaves out, was not seen. | medium | Import maps (`imports` and `scopes`) and such scripts are read. A module that exports and imports what cannot be seen keeps its strings plain (Jev `plain_when_exporting`, `bare_cannot_lead_back`) |
| 8 | A function that a worker made of text takes from another file ran without its strings (`ReferenceError`), exit 0. | medium | The file that makes the worker is named on the error output and in `--json` (Jev `file_and_warn`, confidence 0.63); which other file it is cannot be told |
| 9 | With `--integrity`, two files that a page loads as modules shared the short names that Harden gave: the payload ran as a sloppy script. | low | The payload of a file known as a module is strict |
| 10 | The count of scripts in a folder that is left out counted `node_modules`, and was missing from the JSON when the leak scan stopped the run. | low | Only what is the bundle's is counted; `left_out` is in both |
| 11 | `<!--` in a script, `var arguments`, a string inside `with`: a parse error, a wrong name, a decoder that the object of `with` answered. | low | A file is read as a script first; `arguments` and `eval` are never given as names; strings inside `with` stay plain |

Also found by the review, in this ticket itself: the line about `export { x as "a name" }` above said "a syntax error". It was worse, and is corrected: the export went out under another name.

**Decisions after the review (Jev).** `root_or_confirmed` 0.91 (0.89); `file_and_warn` 0.68 (**0.63**, the weakest: over keeping the whole bundle plain, 0.08, and the importers too, 0.06); `plain_when_exporting` 0.80 (0.76), over stopping the run (0.16); `globalthis_when_shadowed` 0.76 (0.71), over `globalThis` always (0.15); `bare_cannot_lead_back` 0.81 (0.77); `plain_with_reason` 0.95 (0.94) for a function of that name in a classic script; `own_file_in_timing` 0.94 (0.93) for the one test with a clock. No requirement contradicted.

**Jev on the diff.** Gate *escalate* (composite 0.70; 0.74 for the files of the corrections) and review *escalate* (0.72), for low confidence only: no defect named, ten claims verified (0.43 to 0.98), none contradicted. Lowest confidence for `bundled.mjs` and `mangle.ts`. Merged under the owner's standing word that a pull request may be merged when every check is green; the owner is told.

**Checks.** Harden with its timing project: 620 tests in 30 files. `bundled.mjs` with the packed tarball: nine of nine pages say the same, and it is red with a package that writes nothing. `installed.mjs`: every step held. The journeys `clone-beacon` and `tamper-guard`: passed. sdk 176, gate 46, e2e 28 (the files to run before a push), types and Biome clean.

