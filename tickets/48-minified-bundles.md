# 48. A minified bundle is accepted, and fast

**Status:** 48a built 2026-12-23, D-334 to D-342 (and D-313, decided with slice 47). 48b (strings) follows.

**Goal:** what customers ship is minified, and Harden refused it. Ticket 47 left this as its first limit. Measured on a minified chunk of Webpack (217 KB, gzip 67.9 KB) and one of Next.js (113 KB) before this slice:

| | Webpack chunk | Next.js chunk |
|---|---|---|
| Time | 54 s | 48 s |
| Output with names only, gzip | +59 % | +62 % |
| With strings too | +72 % | +75 % |
| What Harden did | emitted unchanged (budget 35 %) | emitted unchanged |

Where no file can hold the Canaries, such a run ends with exit 1.

**Three causes, and what 48a does**

1. **A minifier's one-letter names became names of two to five letters.** A name of one or two letters stays (D-313). It carries no meaning that renaming could take away.
2. **The printer wrote indentation and new lines**: +17 % gzip on a minified file before anything was protected. Every file is now printed without white space of its own (D-335). Printed so, the Webpack chunk is 0.2 % larger than it came.
3. **Each name walked its whole scope again** (`scope.rename` of Babel, 3,599 walks for that chunk). Names are now set from the lists that Babel's crawl keeps for each binding: its declaring identifier, its references, and the targets inside its assignments (D-336). 3,599 names: 0.25 s in the prototype.

**Found on the way: five shapes that the Harden of 0.3.0 renames wrongly.** They come from Babel's `scope.rename`, were seen in a script run before and after, and each gets a test that fails first:

| Shape | After Harden 0.3.0 |
|---|---|
| `let first; for ([first] of list) {}`, also `for ({ first } of list)`, `for ([head, ...tail] of list)` and `for ([first] in o)` | The head of the loop keeps the old name: `first is not defined` in a module, a global written in a script |
| `[value, value] = pair` | One of the two keeps the old name |
| `var later; function f(read = () => later) { var later; }` | The closure of the parameter reads the outer name, which was renamed, and its own was not: `later is not defined` |
| `catch ({ alpha, beta = alpha })` | `alpha is not defined`: Babel's crawl ties that use to nothing |

The first three are right in the lists of the crawl, so the new way of renaming corrects them. The fourth is wrong in the crawl itself: the names of a catch clause whose parameter is a pattern stay (D-339).

**Found while building, and built with it**

| Found | Seen with | What is done |
|---|---|---|
| **A production build of Vite got nothing but the Canaries.** The minifier of Vite 8 writes every string in backticks; the string pass read only strings in quotation marks. 0 names, 0 strings, and no word about it. | the job "Bundled", minified for the first time | A string in backticks with no `${…}` and no tag is encrypted like any other (D-342). With either it stays: 48b |
| **One build in fifty of a small bundle ended with exit 1.** Printed without white space, the strings of the tool's own test module fit the budget for some seeds, narrowly, and the Canaries then did not. The trap is older than this slice (any file with strings between about 25 and 35 %), but the slice moves real files into it. | a test of the tool that tries fifty seeds | Strings give way to the Canaries in one file, which says so (D-341) |
| `export const SKUS = …` came out as `export const d8 = …` in the first version of the new pass: `scope.rename` had split such a statement on the side. | a test of this slice | A variable exported where it is declared keeps its name, as an exported function does (D-340) |

**What is built**

1. `packages/harden/src/passes/mangle.ts`: short names stay; one pass sets all names from the lists; the names of a catch pattern stay; a variable exported where it is declared keeps its name.
2. `packages/harden/src/babel.ts`: `compact` for every file.
3. `packages/harden/src/passes/strings.ts`: a string in backticks. `packages/harden/src/engine.ts`: strings give way to the Canaries.
4. Tests, each seen failing first (`renaming.test.ts`, `printing.test.ts`, `mangle-slow.test.ts`, and in `strings.test.ts` and `cli.test.ts`): the five shapes; a minified file is accepted with the default budget, with names only and with strings, and carries Canaries; 20,000 names in under ten seconds (364 s before, 0.7 s now, in `harden-timing`); and 360 generated scripts of 55 shapes that nest in each other (shadowing, patterns, loops, classes, closures in parameters, catch), run before and after in `node:vm` as a module, as a CommonJS file and as a script of a page. The test of truth is what a script does, not another renamer (D-336). Four older tests compared printed text with spaces and were rewritten to what they mean; one had a budget fitted to the old size.
5. `tools/sdk/compat/bundled.mjs`: each bundler build twice, minified and not: 17 pages (D-338). A minified file may not be refused for its size, and its strings must be encrypted.
6. `docs/harden.md`, `CHANGELOG.md` (0.3.1), QASUITE.md §12, OPERATION.md §5.3, MEMORY.md.

**Measured after**

| | Before | After |
|---|---|---|
| Webpack chunk, 217 KB minified | 54 s, +59 % names, +72 % strings, emitted unchanged | 0.6 s, +0.2 % names, +12.4 % with 779 strings |
| Next.js chunk, 113 KB | 48 s, +62 %, emitted unchanged | 0.3 s, +0.5 %, +13.4 % with 480 strings |
| 20,000 names of 5,000 functions | 364 s | 0.7 s |
| Next.js 16.5.3, static export, through the tool with the default budget | refused | 2.3 s, 1,764 strings in 11 scripts; the page hydrates, loads its lazy chunk and says the same in Chromium |
| The job "Bundled" | 9 pages, none minified | 17 pages, 8 of them minified, all say the same in Chromium |

**Decisions (Jev)**

- Two slices: `two_slices_names_then_strings` 0.94 (0.93). 48a is names, printing and speed; 48b is strings in backticks, a budget that leaves some strings plain instead of all, and files nested too deep. D-334.
- Printing: `compact_always` 0.72 (0.67), over Babel's `minified` for every file (0.19) and compact only for input that looks minified (0.02). One rule. D-335.
- Renaming: first `both_and_compare` 0.52 (confidence 0.44, low): a single walk that resolves every identifier, compared in tests with `scope.rename`. Then `scope.rename` itself turned out wrong in the shapes above, and a walk of my own would have to decide for every identifier position what it is (Babel's `isBindingIdentifier` also says yes for the exported name of `export { a as b }`). Asked again with those facts: `binding_lists_checked_by_behaviour` 0.89 (0.87). D-336.
- A file nested too deep (2,000 terms joined by `+` end with a stack overflow in the printer): `larger_stack_in_the_tool` 0.90 (0.88). Built in 48b. D-337.
- The compatibility job: `both_for_every_bundler` 0.34 (confidence **0.23**, low), next to minified for the bundlers that minify by default (0.32) and minified only (0.29). Followed: it is the one that keeps the nine pages that found the defects of slice 47 and adds what customers ship. D-338.
- A catch pattern: `names_of_a_catch_pattern_stay` 0.83 (0.80), over keeping only the names that the pattern names again (0.16). Jev marked the third requirement (no own copy of Babel's scope resolution) as contradicted; the code asks Babel for the names of the pattern and resolves nothing itself. D-339.

- An exported variable: `exported_variable_keeps_its_name` 0.49 (confidence **0.39**, low), next to splitting the statement as before (0.44). Followed: one rule for functions and variables, and the public name was readable beside the new one either way. D-340.
- No room for the Canaries: `strings_give_way_in_one_file` 0.86 (0.84), over reserving room in every file (0.12). D-341.
- Strings in backticks: `plain_templates_into_48a` 0.97 (0.96). This changes the cut of D-334, which rested on a measurement without Vite. D-342.

Requirements contradicted: only the one named under D-339.

**Honest limits**

- **In a minified build Harden renames next to nothing**: the names are the minifier's and stay. With the `light` profile such a build gets only what is planted. The report shows `0 names`; it does not warn.
- A string in backticks with an expression or a tag stays plain (48b). So does every string of a file whose encrypted strings do not fit the budget: all or none, until 48b.
- A file nested some thousand deep still ends the run with `parse error: Maximum call stack size exceeded` (48b, D-337).
- Babel's crawl is taken as the truth of which identifier stands for which binding. Where it is wrong the renaming is wrong; one such place was found and its names stay (a catch pattern). The generated scripts are 55 shapes that I thought of, not all of JavaScript.
- Next.js is tried by hand, not in the job.
- The names that Harden gives are as before, two to five letters: a file that is not minified comes out with longer names than a minifier would give it.
