# 49. The file that carries what is planted is one that every visitor loads

**Status:** built, reviewed twice, the findings corrected (below); the corrections of the second review were read by nobody else. It waits for 0.3.1 to be published and goes into the version after it. Plan: [plans/2026-12-24-slice-49-the-file-that-carries.md](../plans/2026-12-24-slice-49-the-file-that-carries.md). Decisions D-439 and D-460 to D-469.

## Why

Harden plants the Canaries, the Clone Beacon and the integrity marker in one file of a bundle, the carrier. It was the first file by path that had room. A bundler names its files `assets/de-Bx1.js`, `assets/index-C7h.js`, `assets/vendor-D2k.js`: the first is a chunk of messages that only a visitor with that language loads. What followed:

- **The Clone Beacon did not run** for most visits of a copied site. It runs when its file does.
- **The Build was not watched.** Guard looks for the marker in the files that the page has loaded.
- **The marker often had no room.** A small file holds the Canaries and nothing more (D-437).

## What changes

The files are asked in this order (`carriersInTurn` in `engine.ts`):

1. the files that load when a visitor opens the site, 2. those that load later, 3. workers, worklets and what only they import. In each group the largest first, then by path.

A file that is asked gives up as many of its strings as it takes; it is not passed over because it holds them all. In each group a file with room for the Canaries alone comes after one with room for an entry of the marker too.

**What loads when a visitor opens the site** (`loadingOf` in `scripts.ts`):

- What the `index.html` at the top of the bundle names: script tags that a browser with modules runs, and what a script in the page imports, also with `import()`. One matching address is enough, whatever folder the site is served from. A page in any other place says nothing.
- Where that page is missing or names no script of the bundle: the files that no other file loads. Of files that load each other in a circle it is what each of them reaches through static imports. That is the entry of a Vite build, whose lazy chunks import it back.
- A file that hands its text to a loader (a chunk of Webpack or Rspack, a file of SystemJS) is none of these. In such a build it is the file with the runtime, a chunk that starts something (its push has a third part: the runtime is a file of its own, as with Symfony Encore), and the chunks that these need by id.
- A file that another script only names is none, as Vite writes the worker of pdf.js: an address that is given to a variable, to a member or to a call, not one in a list or an object, and not where the named file itself loads the one that names it.
- A file that says of itself that it runs beside a page is none either: `importScripts` at its top, or anywhere in a file that makes no element; a listener for `install`, `activate`, `fetch` or `push` at its top; `skipWaiting()`, `clients.claim()`. The top is also a function that is called on the spot, as bundlers write around a script.
- In each case everything that these import statically.

| | Decision | Jev (probability, confidence) |
|---|---|---|
| D-439 | Files that load at once first, then the largest | `loaded_at_once_then_largest` 0.79, 0.76; it marks "a build that passes today passes" as contradicted, see below |
| D-460 | One walk: the strings of a file give way when it is its turn, not after all files were asked | `one_walk` 0.46, **confidence 0.35, low**, over `two_walks_as_today` 0.35 |
| D-461 | A file without room for the marker comes after one that has it. The other half of this choice, the number of pages, was taken back with D-462 | `most_pages_then_largest` 0.90, 0.88 |
| D-462 | The top `index.html` decides, else the imports; other pages say nothing, and pages are not counted | `top_index_page_else_imports` 0.70, 0.65 |
| D-463 | A chunk that hands itself over loads later | `pushed_chunk_loads_later` 0.93, 0.92 |
| D-464 | Service workers are known by what only they do; `new URL(…).href` is read as an address | `signs_of_a_service_worker_and_href` 0.87, 0.84 |
| D-465 | Of files that load each other: what every one of them reaches statically | `what_every_file_reaches_statically` 0.34, **confidence 0.21, low**, over `both_in_two_steps` 0.32 |
| D-466 | An `import()` in a script of the page counts as loading with it | `counts` 0.49, **confidence 0.39, low**, over `only_outside_functions` 0.46 |
| D-467 | Of the second review the general corrections, and React Router and Astro as named limits | `general_ones_now_frameworks_named` 0.84, 0.81 |
| D-468 | A name counts where it stands alone, not in a list | `address_that_stands_alone` 0.61, 0.54 |
| D-469 | The third part of a Webpack push is read. Jev was also for reading Turbopack's `otherChunks`; that part of the question was wrong, see below | `both` 0.94, 0.93 |

D-439: every file is still asked, so a build passes when one has the room, as before.

D-460 was taken at low confidence. Two walks passed over the entry for a file that loads later in 25 of 622 generated sites, one walk in 7 of 609, and it is the shorter code. It costs some encrypted strings (below).

D-465: the rule that lost to it by little adds the files that nobody asks for with `import()` as a second step. A chunk that two lazy chunks share is one of those, and never loads at once.

## The review, and what changed after it

One independent review of the first commit; it said to hold the change for the first two findings. All were reproduced.

| Finding | Now |
|---|---|
| 1. The lazy chunks of Vite import the entry back, so no file was "loaded by nobody", and a chunk carried where before the entry did | D-465 |
| 2. A side page (`offline.html`, a coverage report) made its own small script win over the app | D-462 |
| 3. Without a page a worker, a chunk of Webpack or a file for old browsers could win | D-463, D-464; the rest is a named limit |
| 4. Three pages of a manual won over the shop by their number | D-462 |
| 5. An `index.html` for a site in a folder, with one script, was not understood | One address is enough for this choice |
| 6. Time: 6,000 entries over 4,000 shared files took 7.8 s | Pages are no longer counted: 0.26 s (0.23 before the slice). A carrier of 1.6 MB at the very edge of its budget is a named limit |
| 7. Two promises had no test | The carrier is the same whether a marker is asked for or not: a test. That the marker is counted when strings give way: no test, as breaking it changes only how many strings stay (14 of 294 bundles, mostly by one) |
| 8. Sentences that were not true, here and in `docs/harden.md` | Corrected |

## The second review, and a build of Next.js

One independent review of those corrections, with 27 real builds (Vite 6, Webpack 5.97 and 5.114, Rspack, React Router, SvelteKit). With the page in the bundle all were right. It said to hold the change for the first two findings, both about bundles without the page:

| Finding | Now |
|---|---|
| 1. Webpack writes another header since 5.113 (November 2026), and three more forms were missed: a lazy chunk won | Each form is read; the tests hold the texts of four versions |
| 2. The worker of pdf.js, which Vite only names, won over the entry | D-468 |
| 3. With a relative `base` Vite writes `new URL` in `new URL`: a worker won | Read. It is also known now that such a worker is a module |
| 4. A Webpack worker with chunks of its own counted as an entry | `importScripts` and no `createElement` |
| 5. The legacy chunks of Vite with old targets stand in a function | A function that is called on the spot is read |
| 6. React Router in framework mode names its routes in an object: a route won | Named limit |
| 7. A bundled service worker was missed; an app's own `skipWaiting` was a sign | Corrected |
| 8. Astro names its islands in attributes of its own tag | Named limit, as before the slice |

Then a small app was built with Next.js 16.5, with Webpack and with Turbopack. With the exported pages both were right. Without them the Webpack build took a lazy chunk, because the runtime stands alone and is too small: D-469. For Turbopack the question to Jev said that the runtime's file names the chunks that load with it; it does not, the page does. So nothing is read there, and it is a named limit.

## Measured

Generated sites as Vite writes them: language chunks, an entry, for some a vendor chunk, lazy chunks of which most import the entry back and some share a chunk, a service worker or a side page for a third each, a site in a folder for a third; half of them without the page of the app. Of 1,188 sites the 720 that pass in all three versions:

| | 0.3.0 | 0.3.1 | this |
|---|---|---|---|
| The carrier loads when the site is opened | 68 | 67 | 631 |
| The marker lists every file | 508 | 611 | 709 |
| The marker lists nothing | 134 | 57 | 9 |
| Strings encrypted, all files | 9,335 | 18,144 | 17,707 |
| Time for all 1,188 | 67.7 s | 59.5 s | 62.7 s |

- **With the page in the bundle** the carrier is a file that it loads wherever one has the room: in a second run of 581 such sites the other 66 had none.
- **Without it** a side page's own script won in 43 of 344 sites, where it was larger than the entry (a named limit).
- **Real builds**: 48 of small apps with Vite, Rolldown, esbuild, Webpack 5.97 and 5.114, Rspack, SvelteKit, Next.js, React Router and Astro, most of them without the page: a file that loads when the site is opened comes first in all but three, which are the named limits below.
- 5,312 bundles made to be hard (budgets from 5 to 85 %, files that do not parse, up to three pages): the same ones pass as before the slice, no file is over its budget, and no file but the old and the new carrier differs.
- 5,000 chunks that each import the entry back are read in 0.17 s (0.15 before), 3,000 pages over a chain of 3,000 files in 0.08 s, 90,000 names of other files in 0.65 s (0.20).

## Tested

`packages/harden/test/carrier.test.ts`, 25 tests; each of some eighty broken rules turns one red. Tests that had their carrier by its name now name it in a page.

Jev on the final diff: review `review` (composite 0.78, safe 0.61), gate `escalate` for low confidence (0.74, safe 0.45). Of ten claims nine were verified, one of them at 0.06 (the runtime's file before the chunks: an entry chunk now counts with it), and "every protected file is asked before the run fails" was called unsupported by what it was shown (0.31). For that one the generated bundles stand: the same ones pass as before.

## Honest limits

- The carrier moves in most builds. Whoever looks for the planted lines in a certain file finds them in another; the report names it, as before.
- Where no top `index.html` tells it, Harden goes by the imports. What they do not show: a script for a side page or for old browsers only (the polyfills of Vite's legacy plugin), output for the server in the same folder, which chunks of Turbopack load with the page, the routes of React Router in framework mode, Astro islands, a worker of Webpack without chunks of its own, a service worker built by Workbox in more than one file. Such a file can carry when it is the largest. The report names the carrier, and the guide says to look at it.
- The carrier is the largest file now, and what is planted comes before its strings: a bundle keeps fewer strings encrypted than it could (above).
- A carrier that is full to the edge of its budget is hardened again, up to six times. That is seconds for a file of more than a megabyte.
