# 49. The file that carries what is planted is one that every visitor loads

**Status:** built, reviewed once, the findings corrected (below). It waits for 0.3.1 to be published and goes into the version after it. Plan: [plans/2026-12-24-slice-49-the-file-that-carries.md](../plans/2026-12-24-slice-49-the-file-that-carries.md). Decisions D-439 and D-460 to D-466.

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
- A file that hands its text to a loader (a chunk of Webpack or Rspack, a file of SystemJS) is none of these; the file with the runtime of such chunks is.
- A file that says of itself that it runs beside a page is none either: `importScripts` at its top, a listener for `install`, `activate`, `fetch` or `push` at its top, `skipWaiting()`, `clients.claim()`.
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
| 6. Time: 6,000 entries over 4,000 shared files took 7.8 s | Pages are no longer counted: 0.2 s, as before the slice. A carrier of 1.6 MB at the very edge of its budget is a named limit |
| 7. Two promises had no test | The carrier is the same whether a marker is asked for or not: a test. That the marker is counted when strings give way: no test, as breaking it changes only how many strings stay (14 of 294 bundles, mostly by one) |
| 8. Sentences that were not true, here and in `docs/harden.md` | Corrected |

## Measured

Generated sites as Vite writes them: language chunks, an entry, for some a vendor chunk, lazy chunks of which most import the entry back and some share a chunk, a service worker or a side page for a third each, a site in a folder for a third; half of them without the page of the app. Of 1,303 sites the 785 that pass in all three versions:

| | 0.3.0 | 0.3.1 | this |
|---|---|---|---|
| The carrier loads when the site is opened | 76 | 75 | 689 |
| The marker lists every file | 551 | 667 | 774 |
| The marker lists nothing | 147 | 62 | 9 |
| Strings encrypted, all files | 10,242 | 19,808 | 19,341 |
| Time for all 1,303 | 67.8 s | 59.6 s | 62.4 s |

- **With the page in the bundle** the carrier is a file that it loads wherever one has the room: in a second run of 581 such sites the other 66 had none.
- **Without it** a side page's own script won in 45 of 378 sites, where it was larger than the entry (a named limit).
- **Real builds** of one small app with Vite (four ways, one with `base`), esbuild and Rolldown, with and without the page: the entry carries in each of them. Before, a lazy chunk with a chart library did in all but one.
- 3,654 bundles made to be hard (budgets from 5 to 85 %, files that do not parse, up to three pages): the same ones pass as before the slice, no file is over its budget, and no file but the old and the new carrier differs.
- 5,000 chunks that each import the entry back are read in 0.16 s (0.14 before), 3,000 pages over a chain of 3,000 files in 0.07 s.

## Tested

`packages/harden/test/carrier.test.ts`, nineteen tests; each of 44 broken rules turns one red. Tests that had their carrier by its name now name it in a page.

## Honest limits

- The carrier moves in most builds. Whoever looks for the planted lines in a certain file finds them in another; the report names it, as before.
- Where no top `index.html` tells it, Harden goes by the imports. What they do not show: a script for a side page or for old browsers only (the polyfills of Vite's legacy plugin), output for the server in the same folder, the chunks of Turbopack, a service worker built by Workbox in more than one file. Such a file can carry when it is the largest. The report names the carrier, and the guide says to look at it.
- With a runtime that stands alone (Next.js with Webpack) the runtime is too small to carry; then the largest file does, which is mostly the framework, and may be a chunk that loads later.
- The carrier is the largest file now, and what is planted comes before its strings: a bundle keeps fewer strings encrypted than it could (above).
- A carrier that is full to the edge of its budget is hardened again, up to six times. That is seconds for a file of more than a megabyte.
