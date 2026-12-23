# 47. A page that a bundler made still works after Harden

**Status:** built 2026-12-23, D-309 to D-313; corrected after its independent review the same day, D-315 to D-319; corrected again after a second review of those corrections, D-320 to D-325; after a third, D-326 to D-330; and after a narrow fourth, D-331 to D-333.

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
- The reader was compared with Chromium only. Where the standard and Chromium differ, the side that keeps names or stops loudly was taken: a type `" module "` is no sign of a module, a hash `SHA384-…` stops the run.
- HTML inside a picture (`<foreignObject>`, the `<title>` of an `<svg>`) is read by the rules of the picture, so a module tag there is not seen; a classic tag is, by the second reading. A hash in a comment of a page stops the run although a browser does not read it there (D-331).
- A hash is not found when a letter of it is written by a name (`&fjlig;`), when it is percent-escaped twice, or when the name of the algorithm is broken over two lines of a string.
- A script that calls a function named `await` which another script declares is refused by `--integrity`.
- Two costs are a product: the folders of the pages times the worker addresses of one script, and the import maps of one page times its imports. Seconds in the thousands.
- A hash that a script puts together while it runs is not seen, and one in a `<textarea>` stops the run although no browser reads it.
- A sign of a classic script in a comment keeps the names of a file that is a module everywhere else. That costs the names at its top, nothing more.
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

**The second independent review (2026-12-23), of the corrections above**

The corrections had rewritten `scripts.ts` and added `html.ts`, and nobody but their author had read them. A second reviewer, again in a checkout of its own, compared the reader with Chromium 158 on about 20,000 made-up pages and ran what it reports. Nine findings, none of them high; each is held by a test that failed first, and each of the reviewer's own scripts was run again afterwards, in Node and in Chromium.

| # | Finding | Weight | Correction |
|---|---|---|---|
| 1 | An address that a script gives to `new Worker` or `addModule` was read from the folder of every page, and each hit counted by itself: a classic worker beside one page became a module because another page starts a module worker of the same name. | medium | An address in a script of a page is read from that page. An address in a script file may be read from any page: it is a sign of a module only when all those places are one file. A file that calls `importScripts` is a classic worker |
| 2 | An entry of an import map that is meant for other importers (a scope), or that stands in another page, replaced the import that a browser follows: the circle was not seen and the page stopped. | medium | A map adds ways and takes none away |
| 3 | `<base href>` was applied to the tags before it. | low | It counts from where it stands; only the first one counts |
| 4 | Inside `<svg>` and `<math>` the reader took `title`, `style` and `script` as in HTML: `<svg><title/></svg>` hid the rest of the page, with the classic tags that keep a file's names. | low | The reader knows pictures, formulas and templates (a tag may close itself there, `<![CDATA[ ]]>` is text, a tag of HTML ends the picture). And the signs of a classic script are read a second time without any state, wherever a `<script` stands (Jev `liberal_classic_scan_plus_foreign_tracking`), so that no mistake about where a text ends can lose one |
| 5 | `--integrity` wrapped a module with an `await` at its top or with `import.meta`: exit 0, and the page stopped. `this` at the top of a module became the page. (The first is older than this slice.) | medium | Refused like `import`, exit 1. The payload of a module runs in a strict function of its own (Jev `function_wrapper`) |
| 6 | A hash written `sha-384-…`, with zeros before the number of a character, or escaped twice (JSON in a string of a script) was not found. `SHA384-…`, which Chromium ignores, stopped the run. | low | All of them stop. For capitals Jev had no clear answer (0.16); the standard says that such a name counts, so a browser that follows it refuses the script, and a loud stop is the cheaper mistake. Two more ways that the reviewer's script listed are read as well: a character by its number in the old way (`\53`) and a string that goes on in the next line. A hash that a script puts together (`"sha384-" + rest`, a template) stays unseen: a limit, written in the guide |
| 7 | `var atob; function atob() {}` at the top of a classic script: the decoder got the file's own function. | low | The statements are asked, not the kind of the name |
| 8 | Many files that import one file cost the square of their number. | low | A list is added to instead of copied; equal import maps of many pages are one |
| 9 | A `.cjs` file that a page loads with `<script src>` had all its names changed. | low | A sign of a classic script wins whatever the file is called (Jev `classic_sign_wins_for_every_name`) |

Smaller differences from Chromium, without a broken page by themselves, corrected along the way: a script in a `<template>` or in a picture, a module tag with an empty `src`, a script that is never closed, a classic script with an `import`, a type with white space around it (`" module "`), names for characters such as `&num;` and `&Tab;`, an import map whose address is none or whose folder is left by the name, and what a browser takes for a comment (`<! >`, `<? >`, `</ >`).

Read but not built: the check of nine bundlers accepted a file that Harden reports as skipped. It now refuses one.

**Decisions after the second review (Jev).** `liberal_classic_scan_plus_foreign_tracking` 0.92 (0.91); Jev marked one requirement as contradicted by it (its number 2: reading stays linear, or a mistake of the reader cannot by itself make a module of a classic script that a page loads): both are held by tests, the first with a clock (`loading-slow.test.ts`). `classic_sign_wins_for_every_name` 0.98 (0.98). `function_wrapper` 0.86 (0.83). `list_with_reason` 0.99 (0.99) for the three test files that the guard of the compiled run took for tests that start a worker. `accept_with_reason` 1.0 (1.0) for CodeQL's `js/bad-tag-filter` on the expression that finds the end of a script: it follows the standard's states, where `--!>` ends nothing. The spelling of a hash: `warn_on_uppercase` 0.30 at confidence **0.16**, with "look further" at 0.22; looked further, and **not followed**: the standard counts a name by its ASCII lowercase, so a warning would let through a page that a conforming browser refuses. A third review before the merge: `third_review_now` 0.64 (0.57), over merging first (0.23).

**Jev on the diff.** Gate *escalate* (composite 0.70; 0.74 for the files of the corrections) and review *escalate* (0.72), for low confidence only: no defect named, ten claims verified (0.43 to 0.98), none contradicted. Lowest confidence for `bundled.mjs` and `mangle.ts`. Merged under the owner's standing word that a pull request may be merged when every check is green; the owner is told.

**The third independent review (2026-12-23), of the corrections after the second**

Jev chose a third review before the merge (D-325). The reviewer compared the reader with Chromium 158 again (about 17,800 runs of classic scripts and 7,850 pages with a hash that the browser enforces) and read the code. Eleven findings, none high; its fuzz found two of them, reading found the others. Each is held by a test that failed first (19 new tests), and each of the reviewer's scripts was run again afterwards, the pages in Chromium.

| # | Finding | Weight | Correction |
|---|---|---|---|
| 1 | `--integrity` still wrapped a module whose `await` at the top is followed by `(`, `[`, a template or a sign: as a script that reads as a call of a function named `await`. Exit 0, and the page stopped. | medium | A script that uses the name `await` without declaring it is refused like a module (Jev `undeclared_await_refused`) |
| 2 | A hash directly after a letter, a digit or an underscore was not found: `\u0022sha384-…`, as .NET, PHP and Go write a quotation mark in JSON; also after `\n`, `%22`, and with `%2B` in an address. | medium | No word has to start at the name; the hash is taken by the length that its algorithm has (Jev `no_boundary_exact_length`) |
| 3 | 400,000 backslashes in a row in a file that is searched for hashes: 131 s. New in the corrections before. | low | A row is read once, from its start: 2 ms |
| 4 | 8,000 `<base>` and 8,000 scripts in one page: 162 s. | low | At most eight places per page to start from; a page with more counts its scripts for every file of their name (Jev `cap_with_filename_fallback`): 0.2 s |
| 5 | A script of a picture with `src` and `href`: Chromium runs `href`, Harden read `src`. | low | Every address of a tag is a sign of a classic script |
| 6 | `../shop.cjs` in a page at the top: a browser stays at the top of the site, Harden looked outside the bundle. | low | For signs of a classic script and for imports to follow, such an address also names the file at the top; it is no evidence of a module |
| 7 | An import map in a picture or in a declared shadow root counts in Chromium; Harden left it out, and a circle through it went unseen. | low | A map counts wherever it stands: it only adds ways |
| 8 | A live `integrity` tag was taken for a comment where Harden stays in a picture and Chromium does not: after `</p>`, and behind HTML in the title or the foreignObject of a picture. Exit 0, and the browser blocked the script. | low | `</p>` and `</br>` end a picture. For hashes a page with a picture is read both ways, and a comment hides a hash only where both hide it (Jev `hidden_only_when_both_readings_hide`) |
| 9 | `polyfill: function atob() {}`: behind a label the function was not seen. | low | Labels are looked through |
| 10 | An address that a worker gives to `new Worker` was read from the pages only, never from the worker's own folder: the `b.js` beside the page was taken for the module `workers/b.js`. | low | A script file's addresses are read from its own folder as well; two files of the name, and neither is a module |
| 11 | Angular's list with 130,000 hashes ended the run (one call with all of them). Older than this slice. | low | One by one |

Noticed by the reviewer without a page to show it, corrected as well: `{ type: "module", type: "classic" }` and `{ type: "module", ...options }` counted as a module (now only `type: "module"` alone); `self["importScripts"]`; an inline script with `nomodule` gave a sign of a module; a file name with half a character in it ended the run.

Two costs stay a product and are written down as limits with a test that holds them where they are: the folders of the pages times the addresses that one script gives to workers (2,000 of each: 5.4 s), and the import maps of one page times its imports (20,000 of each: 6.8 s).

One expectation changed with correction 8: a hash in a comment behind `<svg><title/>` now stops the run, because the two readings part there. (The fourth review went further: a comment hides no hash at all, see below.)

**Decisions after the third review (Jev).** `undeclared_await_refused` 0.55 at confidence **0.48**, close to letting a script that a page is seen to load as a classic one through (0.41). `no_boundary_exact_length` 0.98 (0.98). `cap_with_filename_fallback` 0.84 (0.81). `hidden_only_when_both_readings_hide` 0.55 at confidence **0.48** ("none of these" 0.21); Jev marked two requirements as contradicted by it (the three inputs stop; one pass per reading): both are held by tests (`cli-files.test.ts`, `loading-slow.test.ts`). Whether a fourth review runs before the merge: `narrow_review_now` 0.46 at confidence **0.37**, over merging when green and reviewing before the release (0.42). Followed: a short review of the two corrections that Jev picked at low confidence; everything else of this round is reviewed before 0.3.1 is proposed for publishing, and the pull request says which corrections no reviewer has read.

**The narrow fourth review (2026-12-23), of two corrections of the third round**

Jev chose a short review of the corrections that it had picked at low confidence (D-330): the `await` rule of `--integrity`, the two readings of a page for hashes, and the label rule of the string pass. Eight findings, none high; seven corrected test first, one written down as a limit. Each of the reviewer's scripts was run again afterwards.

| # | Finding | Weight | Correction |
|---|---|---|---|
| B1 | A live hash was hidden from both readings: marked text (`<![CDATA[`) with a `<!--` that is never closed, in a picture that also holds HTML. Nine pages, each with exit 0 and a script that Chromium blocks. | medium | A comment hides no hash any more (Jev `comments_hide_nothing` 0.88): what a browser takes for a comment cannot be told without building its tree, and three rounds each found a page that showed it. `withoutComments` and the second reading are gone |
| B2 | The dash of `sha384-` written as an escape was not found: `\u002D` (Django's `escapejs`), `\x2D`, `\-`, `\55`, `%2D`. | medium | Every escape is read, not a list of characters (Jev `decode_every_escape` 0.91) |
| C1 | A function named `TextDecoder` or `atob` in a block of a `.cjs` file is a `var` of the whole file, and nothing until the block has run: the decoder at the top found `undefined`. | medium | The decoder asks `globalThis` whenever the name may be the file's |
| B3 | `<!-->` inside the part of a script that `<!--` opened: the reader stayed in it. | low | The dashes of `<!--` are those of `-->` too. (The hash behind it stops by B1.) |
| B4 | A page of XML (`.xhtml`), where marked text may stand anywhere. | low | By B1 |
| B5 | References written twice (a page inside `srcdoc`). And a letter of the hash written by a name, `&fjlig;` for `fj`. | low | References are read twice. The name stays a limit: nobody writes it, and it would take the table of 2,231 names |
| A1 | A classic script whose `await` is a function declared in a block was refused by `--integrity`. | low | A module cannot declare the name at all: a file that does, anywhere, is a script |
| A2 | A text too deep to walk (3,000 `+` in a row) was taken for a module, at the level of the function. | low | Such a text is judged by its words |

Noticed by the reviewer outside its three subjects, not corrected here: a classic script with 2,000 strings joined by `+` cannot be read at all (`parse error: Maximum call stack size exceeded`, exit 1, also before this slice): a loud stop, for slice 48, which is about large generated files.

**Decisions after the fourth review (Jev).** `comments_hide_nothing` 0.88 (0.86): it replaces the two readings of D-329, which were picked at 0.48 and shown to miss. `decode_every_escape` 0.91 (0.89). What follows: `merge_when_green_review_before_release` 0.97 (0.96): the merge does not wait for a fifth round; everything that no reviewer has read (the third round except its two reviewed parts, and these corrections) gets one independent review before 0.3.1 is proposed for publishing.

**Jev on the corrections of the fourth review.** `jev_review`: *review* (composite 0.82, safe to apply 0.78), for confidence below the bar for accepting without a person. Gate: *escalate* (composite 0.76), for low confidence; six claims verified (0.43 to 0.83), and the seventh, that the search stays linear, called unsupported because its test is older than this diff and was not sent: it is held by `loading-slow.test.ts` and by 42 inputs of up to 1 MB that take 139 ms at most. No defect named.

**Checks after the fourth review.** Harden with its timing project: 688 tests in 30 files. `bundled.mjs` nine of nine with the same numbers, `installed.mjs`, the two journeys, sdk 176, gate 94, e2e 28, types and Biome: clean. The reviewer's scripts: its 21 pages with a hash all stop except the one with `&fjlig;`; of 31 spellings 28 are found, and the three others are a sign that is not the ASCII dash and the two limits above; 317 forms of `await`: none that only a module can run is let through; the twelve shapes of a function behind a label or in a block run the same before and after.

**Jev on the corrections of the third review.** `jev_review` on the source diff: *review* (composite 0.79, safe to apply 0.80), the only reason being confidence below the bar for accepting without a person. Gate, in two halves: *escalate* twice (composite 0.57 for `scripts.ts`, 0.75 for the other files), for low confidence and because each half lacks the files of the other half's claims; all ten claims verified in the half that holds their file (0.31 to 0.92), none contradicted, no defect named.

**Checks after the third review.** Harden with its timing project: 687 tests in 30 files. `bundled.mjs`: nine of nine pages say the same, with the same numbers as before. `installed.mjs`, the two journeys, sdk 176, gate 94 (with `scan-runs`), e2e 28, types and Biome: clean. The reviewer's scripts: every form of `await` refused, every spelling of the hash stops, the five pages (`s1`, `s2`, `s3`, `s7`, `s8`) the same before and after in Chromium, the three pages of finding 8 stop, 400,000 hashes read in 0.5 s. The scripts of the second reviewer again: unchanged, with the one stop above as the only new difference.

**Jev on the corrections of the second review.** Gate *escalate* twice (composite 0.70 for `scripts.ts` and `html.ts`, 0.77 for the other files), for low confidence only; no defect named, ten claims verified. One claim, about the spellings of a hash, was called contradicted (0.60) in a call that lacked the file where characters written as numbers are read; with it, verified (0.67). `jev_review` on the two halves of the diff: *review* twice (composite 0.80 and 0.79, safe to apply 0.80); the only reason given is confidence below the bar for accepting without a person.

**Checks after the second review.** Harden with its timing project: 668 tests in 30 files, 46 of them new and seen failing first. `bundled.mjs`: nine of nine pages say the same, with the same numbers of names and strings changed as before the corrections. `installed.mjs`, the two journeys, sdk 176, gate 79, e2e 28, types and Biome: clean. Every script of the second reviewer was run again: all pages the same in Chromium, the two refusals refused.

**Checks (before the second review).** Harden with its timing project: 620 tests in 30 files. `bundled.mjs` with the packed tarball: nine of nine pages say the same, and it is red with a package that writes nothing. `installed.mjs`: every step held. The journeys `clone-beacon` and `tamper-guard`: passed. sdk 176, gate 46, e2e 28 (the files to run before a push), types and Biome clean.

