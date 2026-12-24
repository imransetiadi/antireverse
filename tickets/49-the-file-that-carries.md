# 49. The file that carries what is planted is one that every visitor loads

**Status:** built, not reviewed. It waits for 0.3.1 to be published and goes into the version after it. Plan: [plans/2026-12-24-slice-49-the-file-that-carries.md](../plans/2026-12-24-slice-49-the-file-that-carries.md). Decisions D-439, D-460 and D-461.

## Why

Harden plants the Canaries, the Clone Beacon and the integrity marker in one file of a bundle, the carrier. It was the first file by path that had room. A bundler names its files `assets/de-Bx1.js`, `assets/index-C7h.js`, `assets/vendor-D2k.js`: the first is a chunk of messages that only a visitor with that language loads. What followed:

- **The Clone Beacon did not run** for most visits of a copied site. It runs when its file does.
- **The Build was not watched.** Guard looks for the marker in the files that the page has loaded.
- **The marker often had no room.** A small file holds the Canaries and nothing more (D-437).

## What changes

The files are asked in this order (`carriersInTurn` in `engine.ts`):

1. the files that load with a page, 2. those that load later, 3. workers, worklets and what only they import. In each group: the file that the most pages load, then the largest, then by path.

A file that is asked gives up as many of its strings as it takes; it is not passed over because it holds them all. In each group a file with room for the Canaries alone comes after one with room for an entry of the marker too.

**What loads with a page** (`loadingOf` in `scripts.ts`): what a script tag names that a browser with modules runs, what a script in the page imports, and everything that these import statically. Many bundles hold no page, because a server writes it. Then each file that no other file loads counts as a page.

| | Decision | Jev (probability, confidence) |
|---|---|---|
| D-439 | Files that load with a page first, then the largest | `loaded_at_once_then_largest` 0.79, 0.76; it marks "a build that passes today passes" as contradicted, see below |
| D-460 | One walk: the strings of a file give way when it is its turn, not after all files were asked | `one_walk` 0.46, **confidence 0.35, low**, over `two_walks_as_today` 0.35 |
| D-461 | With several pages: by the number of pages, then by size; a file without room for the marker after one that has it | `most_pages_then_largest` 0.90, 0.88 |

D-439: every file is still asked, so a build passes when one has the room, as before. Of 1,989 generated bundles the same 1,347 pass with and without this change.

D-460 was taken at low confidence. Two walks passed over the entry for a file that loads later in 25 of 622 generated sites, one walk in 7 of 609, and it is the shorter code. It costs some encrypted strings (below).

## Measured

1,256 generated sites as Vite writes them (language chunks, an entry, for half of them a vendor chunk, for some an admin chunk), half of them without a page in the bundle. The 714 that pass in all three versions:

| | 0.3.0 | 0.3.1 | this |
|---|---|---|---|
| The carrier loads with the page | 113 | 98 | 707 |
| The marker lists every file | 406 | 488 | 711 |
| The marker lists nothing | 225 | 167 | 3 |
| Strings encrypted, all files | 5,093 | 9,197 | 8,786 |
| Time for all 1,256 | 35.5 s | 35.4 s | 39.1 s |

1,989 bundles made to be hard (budgets from 5 to 85 %, files that do not parse, up to three pages): the same ones pass, no file is over its budget, no file but the old and the new carrier differs, and the marker changes nothing but its own line.

3,000 pages that each load a chain of 3,000 files are read in 0.9 s (0.15 before).

## Tested

`packages/harden/test/carrier.test.ts`, eleven tests; each of 18 broken rules turns one red. Tests that had their carrier by its name now name it in a page.

## Honest limits

- The carrier moves in most builds. Whoever looks for the planted lines in a certain file finds them in another; the report names it, as before.
- A chunk that a script of Webpack loads by a number is not seen as "later": nothing in the bundle names it. It counts as a page when the bundle holds none, and as a file that loads later when a page names the entry.
- "The most pages" counts the pages of the bundle, not the visits.
- The carrier has about 5 % of the strings of a bundle less than it could: it is the largest file now, and what is planted comes first.
