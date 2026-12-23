# 48. A minified bundle is accepted, and fast

**Status:** 48a built 2026-12-23, D-334 to D-346 (and D-313, decided with slice 47). 48b (strings) follows.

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

**Found before the push: TypeScript input**

Harden takes `.ts` files and writes TypeScript again. No test of the slice gave it one with types in it, and the first hand check did: the class `Basket` became `d8`, and `basket: Basket` kept its name. Babel's crawl does not look into a type annotation, so its lists hold none of the names in one. A bank of TypeScript shapes was written (89 by the end), each hardened, handed to the compiler with `strict`, compiled and run:

| Found | Harden 0.3.0 | The new pass, first version | What is done |
|---|---|---|---|
| A name inside a type annotation: `basket: Basket`, `value is string`, `typeof defaults` | follows | **keeps the old name: 18 of the first 42 shapes fail the compiler** (`Cannot find name 'Basket'`). Nothing changes at run time when a compiler only strips types | The annotation is read in the same traversal, by the rule that `scope.rename` had (what Babel counts as referenced or binding, found through its scope). D-343 |
| A declared variable: `declare const buildVersion: string`, also `let`, `var`, and what stands in `declare global { }` or `declare namespace X { }` | **renamed: the code reads `d8`, which nobody sets.** With `typeof` it takes the other branch, without it throws | the same | It keeps its name. D-344 |
| `function read(this: Line, extra: number)` | **`this` is renamed and becomes a real first parameter: `read.call(line, 1)` gives `NaN` after compiling** | the same | A binding named `this` keeps its name. D-345 |
| `interface Calc { add(…): number }` with a local `add` in scope; also `abstract area(): number` and the overload signatures of a class method | the member is renamed, the object that has it is not: the compiler refuses | the same | The key of a signature is no use of a local. D-345 |
| `namespace Shop { export const size = 2; }` | **`Shop.size` is `undefined` after compiling**: the statement was split into `const x = 2; export { x as size };`, which a namespace may not hold | right | Already right by D-340; now it has a test |

So of the 66 shapes that both versions were given, 0.3.0 fails the compiler in five and changes what three of them do; the new pass fails none.

With strings encrypted a TypeScript file has never passed a strict check: the decoder that Harden adds is plain JavaScript. What the 89 shapes do when compiled and run is the same with strings encrypted. Three older defects of the string pass on TypeScript are written down for 48b (D-346): `declare module "name"` loses its string and becomes a namespace; `import x = require("name")` and `typeof import("name")` stop the file with a loud parse error; a string key in a signature (`interface W { "a-key": number }`) becomes the decoder's variable. None changes what a file does.

**What is built**

1. `packages/harden/src/passes/mangle.ts`: short names stay; one pass sets all names from the lists; the names of a catch pattern stay; a variable exported where it is declared keeps its name; the names in type annotations follow; a declared variable, a `this` parameter and the key of a signature stay.
2. `packages/harden/src/babel.ts`: `compact` for every file.
3. `packages/harden/src/passes/strings.ts`: a string in backticks. `packages/harden/src/engine.ts`: strings give way to the Canaries.
4. Tests, each seen failing first (`renaming.test.ts`, `printing.test.ts`, `mangle-slow.test.ts`, and in `strings.test.ts` and `cli.test.ts`): the five shapes; a minified file is accepted with the default budget, with names only and with strings, and carries Canaries; 20,000 names in under ten seconds (364 s before, 0.7 s now, in `harden-timing`); and 360 generated scripts of 55 shapes that nest in each other (shadowing, patterns, loops, classes, closures in parameters, catch), run before and after in `node:vm` as a module, as a CommonJS file and as a script of a page. The test of truth is what a script does, not another renamer (D-336). `typescript.test.ts`: 89 TypeScript shapes, three seeds each, pass the compiler after Harden as before it, and say the same when compiled and run, with names only and with strings encrypted (51 tests seen failing first). Four older tests compared printed text with spaces and were rewritten to what they mean; one had a budget fitted to the old size.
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

- Names in type annotations: `annotations_follow_the_old_rule` 1.00 (1.00), over keeping every name that an annotation names (0.00). D-343.
- A declared variable: `ambient_keeps_its_name_now` 1.00 (1.00), over a later slice. D-344.
- The `this` parameter and the keys of signatures: `fix_both_now` 1.00 (1.00). D-345.
- The older defects of the string pass on TypeScript: `into_48b_written_down` 0.97 (0.96), over fixing them in 48a (0.02). D-346.

Requirements contradicted: only the one named under D-339.

**Honest limits**

- **In a minified build Harden renames next to nothing**: the names are the minifier's and stay. With the `light` profile such a build gets only what is planted. The report shows `0 names`; it does not warn.
- A string in backticks with an expression or a tag stays plain (48b). So does every string of a file whose encrypted strings do not fit the budget: all or none, until 48b.
- A file nested some thousand deep still ends the run with `parse error: Maximum call stack size exceeded` (48b, D-337).
- Babel's crawl is taken as the truth of which identifier stands for which binding. Where it is wrong the renaming is wrong; one such place was found and its names stay (a catch pattern). The generated scripts are 55 shapes that I thought of, not all of JavaScript.
- TypeScript: the 89 shapes are what I thought of. A `.tsx` file is not among them (the compiler would need the types of a JSX library), nor are decorators. With strings encrypted a TypeScript file does not pass a strict type check, as before.
- Next.js is tried by hand, not in the job.
- The names that Harden gives are as before, two to five letters: a file that is not minified comes out with longer names than a minifier would give it.
