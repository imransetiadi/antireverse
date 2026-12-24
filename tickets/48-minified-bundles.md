# 48. A minified bundle is accepted, and fast

**Status:** 48a built 2026-12-23, D-334 to D-350 (and D-313, decided with slice 47), reviewed and corrected. 48b (strings) built 2026-12-24, D-352 to D-360, reviewed and corrected, below. 48c (files nested too deep) built 2026-12-24, D-361 to D-367, at the end, reviewed and corrected.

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

**The review of 48a, and what was done**

An independent review read the slice at its second commit and kept its scripts (a bank of 116 more TypeScript shapes, 171 JavaScript shapes, 300 generated programs with short names, JSX, two classic scripts that share names, the retry for the Canaries). It reproduced 12 findings; each was reproduced again before it was touched. Found right: the JavaScript shapes but one, the five shapes of this ticket, short names (50,384 names given, no script differs), compact printing, strings in backticks, the numbers above.

| # | Found | Since | What is done |
|---|---|---|---|
| 1 | `import alias = helper` keeps the old name of `helper`: the crawl passes over it | this slice | It is read like a name in an annotation |
| 2 | A parameter that is a property, `constructor(public items)`, is renamed with a local `items`: the property has another name, and uses in the body read the local | 0.3.0 | Such names stay. D-347 |
| 3 | A member of an enum, what a namespace exports, and an enum or namespace exported from a namespace are read by their bare name inside, and Babel ties that name to a local outside: `enum Size { Small = 1, Large = Small * 2 }` with a `const Small` | 0.3.0 | Such names stay. D-347 |
| 4 | A rest parameter that is a pattern, `(...[first = outer])`: what it reads is tied to a `var outer` of the body, and the script ends with `… is not defined` | 0.3.0 | The names in such a parameter stay. D-349 |
| 5 | A new name can be that of a global which a loop makes by writing it in its head, `for ([d8] of list)`: the crawl lists it nowhere | 0.3.0 | The namer gives no name that the file has anywhere. D-349 |
| 6 | An interface or type exported from a namespace, named like a local outside: the declaration is renamed, `Shop.Size` is not | this slice | By D-347 |
| 7 | A pattern in a function type inside an annotation is renamed, which the compiler refuses (`({ first }: Pair) => number`) | this slice | The annotation takes what the crawl would take as a use, no more |
| 8 | A name in the signature of a function is tied to what the body declares: `make(): Basket` with a `class Basket` in the body | 0.3.0 | The compiler's own rule, measured. D-348, D-350 |
| 9 | `Config` in `import("./x").Config` is renamed with a local `Config` | 0.3.0 | It names a member of that module, like the right of `Shop.Size` |
| 10 | A file that calls `eval` and gives up its strings for the Canaries says only the first | this slice | The report says both |
| 11 | Tests that a wrong change did not turn red: the order of the files that give way, a computed key of a signature, the right of a qualified name; two cases of `written()` that nothing needs | this slice | Tests for each; the two cases are gone |
| 12 | `docs/harden.md` said more of TypeScript than holds; a comment in `babel.ts` said that all comments are dropped (one with `@license` or `@preserve` stays) | this slice | Corrected |

While correcting, two more were found by probing what the compiler does. A type and a value may share a name, and Babel knows values only: `interface Point { … }` with a `const Point` inside a function, or the type `Date` of the language with a parameter `Date`, came out with the type renamed to the value (0.3.0 too). And the first wording of the rule for signatures (D-348: outside unless a parameter) was itself wrong for a `const` of the body named in the return type, which works today; 34 small files given to the compiler say what it sees from a signature (D-350):

| From the signature of a function | A type name | `typeof name` |
|---|---|---|
| a parameter | no type | seen, but not from a type parameter |
| the function's own name, a function declared in the body | no type | seen |
| a `const` or `let` of the body | no type | seen from the return type and from a type parameter, not from a parameter |
| a `var` of the body, a class of the body | not seen | not seen |

The rule for a name that is read as a type (D-348, as built): it changes with its value where every value of that name in the file is a type as well (a class, an import, `import x = …`) or has a type of that name beside it in its own scope (`const Tier = …; type Tier = …`). Anywhere else the name stays, wherever the file has it.

Each correction had its failing test first: the review's 116 shapes and 57 written after it joined the bank of the test (262 shapes now, each compiled strictly after Harden with three seeds, and run). 48 tests failed on the code as it was. One thing about the test itself: when one file of a project does not parse, the compiler reports that and checks no types in any other file. A file with a known loud stop (D-346) had made the check blind; such files are now left out by name, and the test holds one file that the compiler must refuse.

Then each new rule was broken on purpose, one change at a time, 55 in all, and the tests run: 39 turned red at once. Of the 16 that did not, 10 got a shape that catches them, 5 were code that nothing needs and are gone, and one stays without a test: the names that stay are also kept out of the namer's reach, which matters for `eval`, the one such name short enough to be given.

The review's own scripts, run again on the corrected code: of its 116 TypeScript shapes none fails (26 did; 0.3.0 fails 35), the rest as before. The output for JavaScript is the same byte for byte as before the correction on 26 files of real bundles (1 MB, both profiles), and as fast.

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

After the review:

- Parameter properties, enum members, what a namespace exports: `such_names_stay` 0.99 (0.99), over resolving each construct as the compiler does (0.01) and fixing only what this slice broke (0.00). D-347.
- A type and a value of one name, and a name in a signature: `two_small_rules_now` 0.97 (0.96), over a resolver for types (0.00) and written limits (0.03). D-348. Built as said above; the scope comparison of the first wording became "a type beside it in its own scope", which is the same rule seen from the value and keeps `const Tier`/`type Tier` renamed as before.
- A rest parameter that is a pattern, and the global of a loop's head: `fix_both_now` 1.00 (1.00). D-349.
- The signature rule, once the compiler had been asked: `visibility_table_from_compiler` 0.98 (0.98), over keeping a name that stands in `typeof` in a signature (0.02), keeping it for every `typeof` (0.00) and the first wording (0.00). D-350.
- Who reads the correction: `merge_and_review_with_the_unread` 0.82 (0.78), over a second review before the merge (0.18) and none at all (0.00). D-351.

Jev on the diff of the correction: review `review` twice (composite 0.83 and 0.81, safe to apply 0.79 and 0.80; the rubric that limits is the test gap, at a confidence of 0.56 to 0.72); gate `escalate` (composite 0.73, safe to apply 0.45): 9 of 9 claims verified and none contradicted, 8 of them below the confidence at which Jev accepts alone, and the correctness of `mangle.ts` at a confidence of 0.17. On the diff before the review it had said `review` (0.78) and `escalate` (0.77). So Jev does not vouch for the renamer; the tests, the compiler and the review's scripts do, and an independent reading of the correction is still owed (D-351).

Requirements contradicted: only the one named under D-339.

**Honest limits**

- **In a minified build Harden renames next to nothing**: the names are the minifier's and stay. With the `light` profile such a build gets only what is planted. The report shows `0 names`; it does not warn.
- A string in backticks with an expression or a tag stays plain (48b). So does every string of a file whose encrypted strings do not fit the budget: all or none, until 48b.
- A file nested some thousand deep still ends the run with `parse error: Maximum call stack size exceeded` (until 48c, at the end of this ticket).
- Babel's crawl is taken as the truth of which identifier stands for which binding. Where it is wrong the renaming is wrong; two such places were found and their names stay (a catch pattern, a rest parameter that is a pattern). The generated scripts are 55 shapes that I thought of, not all of JavaScript.
- TypeScript: the rules for types hold for type annotations and for the names that stay. A type written elsewhere (a type parameter's constraint, `as`, a type argument) is read by Babel in the scope it stands in; in the signature of a function that can differ from what the compiler sees (`<T extends typeof config>` with a `var config` in the body). `.tsx`, decorators and `accessor` fields were not tried; an `accessor` field does not parse. The table of D-350 was measured with the compiler 7.0.2 and is not taken from its specification.
- **The correction has not been read by an independent reviewer** (D-351). It is in the scope of the review before 0.3.1.
- What the review did not do: the job "Bundled" and the browser journeys were not run by it (CI runs both), and the `maximum` profile was not tried.
- TypeScript: the 89 shapes are what I thought of. A `.tsx` file is not among them (the compiler would need the types of a JSX library), nor are decorators. With strings encrypted a TypeScript file does not pass a strict type check, as before.
- Next.js is tried by hand, not in the job.
- The names that Harden gives are as before, two to five letters: a file that is not minified comes out with longer names than a minifier would give it.

---

## 48b. More of the text is encrypted, and a full budget leaves the rest

**Status:** built 2026-12-24, D-352 to D-360. Read by an independent reviewer: seven findings, corrected (see "The review of 48b, and what was done"). The correction itself is not read by a second reviewer yet (see the end).

**Why**

Three things were left of the strings pass when 48a was cut (D-334, D-342, D-346).

| What | Measured before |
|---|---|
| A template with an expression, `` `Hello ${name}` ``, stays plain | 5 % of the text of a Next.js build (69 templates, 101 pieces, 2,396 bytes), 0.1 % of a Vite and of a Webpack build |
| A file whose encrypted strings pass the size budget keeps **all** of them plain | A catalogue of 400 messages (28 KB, gzip 6.2 KB) grows by 107 % with its strings encrypted; with the default budget of 35 % not one of the 400 was encrypted |
| Three defects of the strings pass on TypeScript given as source (D-346) | `declare module "name"` loses its string and becomes a namespace; `import x = require("name")` and `typeof import("name")` stop the file with a parse error; a string key of a type signature becomes the decoder's variable |

**What is built**

1. **A template with expressions** (D-352). Each piece of text of three characters or more becomes one more expression of the same template: `` `Hello ${name}, you have ${count} items` `` is written `` `${__ar_s0}${name}${__ar_s1}${count}${__ar_s2}` ``. A shorter piece (`": "`, `"/"`) stays where it is, with its escapes as they were written. The template stays a template because `+` is not the same: a template asks `toString` of what stands in it, `+` asks `valueOf` first (`{ valueOf: () => 5, toString: () => "five" }` gives `Price: five` in a template and `Price: 5` with `+`). A piece stays where a string stays: half of a surrogate pair, the body of `with`. A template that is a type (`` type Route = `/api/${string}` ``) is another kind of node and is not touched.
2. **A tagged template stays plain** (D-353), as before: `` html`…` ``, `` gql`…` ``. It gets a slice of its own, together with a page in the job "Bundled" that uses a real tag library.
3. **TypeScript.** A string stays where the language wants a string and no expression: the name of a declared module, of `import x = require("name")` and of `import("name")` in a type, and a key that is not computed, of whatever has one (a signature of an interface or of a type, a declared or abstract method, an accessor). With that, Harden stops at no shape of the bank when strings are encrypted (two before).
4. **The budget** (D-354). Where all strings of a file do not fit the size budget, the longest are encrypted first, as many as fit, and the rest stay plain; of two strings of one length the one that the pass meets first goes first (the order of the file, except that a string inside the `${…}` of a template comes after the pieces of that template), so that the same file gives the same choice. The file says so (`string encryption in part: the 37 longest of 400 strings; all of them would be gzip size +107.4%, over the 35% budget`), the result has `stringsPlain`, and `--json` has `strings_plain`. Where not one fits, it is as before: names only, or unchanged. The one longest string is always tried before that is said.
5. **What a bundle plants comes first** (D-357, D-358), found by the tests of the marker: a file that has filled its budget with strings has no room left, the Canaries found none or the marker listed no file where it listed all before. Now every file fills its own budget; then **one** file, the one that holds what is planted, is taken again with the planted text counted beside its strings. It keeps the longest strings that fit beside what is planted, or none (`the file needed the room for what is planted`). This replaces the rule of 48a, under which that file gave up every string, and only for the Canaries.
   Which file that is: the file that held it before this slice (D-359, after the review). Then a file had all its strings or none, and the first by path in which the Canaries still fitted was taken. So the files are asked by path. A file that has only a part of its strings, because all of them were over its budget, had none then: it is taken again with the planted text counted, and is the holder if the Canaries then fit. A file with all its strings, or with none, is the holder if the Canaries fit beside what it has; a marker that would then list fewer files than it could makes that file give its strings way too, where the marker lists more files for it. Where no file holds the Canaries so, the first by path that holds all its strings and holds the Canaries with fewer gives way, as in 48a.
   The room is measured with a marker that names no Build, whether a marker is planted or not. So the strings of a build depend neither on the Build id, which is new at every run, nor on `--no-integrity-marker`: two runs are the same bytes apart from the marker's line, as `docs/harden.md` promises, and the output with a marker is the output without it and that line.

**How many strings fit** is found by trying, at most four times for a file. The size does not grow in a line with what is encrypted: the decoder is paid once, and text in base64 packs better the more of it there is. The first try takes the size to grow with the weight to the power of 0.6 (weight: the length of a string and 12 for its line in the decoder), from the file with every string down; each later try reads the power off the two nearest files that are known. A try that fits and uses 85 % of the room ends the search.

| File | Budget | Strings encrypted | Budget used |
|---|---|---|---|
| Catalogue, 400 messages, gzip 6.2 KB (all: +107 %) | 10 % | 2 | 77 % |
| | 20 % | 11 | 89 % |
| | 35 % | 37 | 95 % |
| | 50 % | 70 | 90 % |
| | 80 % | 168 | 90 % |
| Vite build, 221 KB, 805 strings (all: +13.2 %) | 5 % | 28 | 93 % |
| | 10 % | 308 | 92 % |
| Webpack chunk, 217 KB, 779 strings (all: +12.4 %) | 5 % | 38 | 93 % |
| | 10 % | 358 | 90 % |

A file over its budget costs two to six passes over that file (1.9 s for the 217 KB chunk at a budget of 10 %); a file within its budget costs what it cost.

**Why only 37 of 400.** Encrypted text does not pack. The messages packed to a quarter of their length; encrypted, a message is as long as it is. One string in ten is what 35 % of that file holds, and the decoder alone is 6 % of it.

**Decisions**

| | Decision | Jev |
|---|---|---|
| D-352 | The pieces of a template with expressions become expressions of the same template when they have three characters or more | `pieces_of_three_or_more` 0.74 (0.70); every piece 0.17, `+` 0, leave plain 0.03 |
| D-353 | A tagged template stays plain until a page with a real tag library tries it in a browser | `tags_in_their_own_slice_with_a_real_library` 0.97 (0.96) |
| D-354 | A full budget: the longest strings first | `longest_first` 0.98 (0.98) |
| D-355 | A file nested too deep: the tool runs the whole run again in a thread with a larger stack (48c) | `again_in_a_thread_when_too_deep` 0.84 (0.81) |
| D-356 | Two pull requests: strings (48b), then deep files (48c) | `two_pull_requests_strings_then_deep` 0.51, **confidence 0.41, low**; three pull requests 0.44. Followed; the owner is told |
| D-357 | What is planted comes first: the one file that holds it is taken again with the planted text counted | `holder_taken_again_with_planted_counted` 0.95 (0.96); room in every partly filled file 0.03 |
| D-358 | The marker's room is counted whether a marker is planted or not | `marker_room_counted_always` 0.96 (0.97); asked again after the review with the measured size of a marker (up to 500 bytes with 32 files, not 250): the same, 0.92 (0.93) |
| D-359 | After the review: the file that holds what is planted is the file that held it before the slice | `holder_chosen_as_before_the_slice` 0.78 (0.81); the file where the marker lists most 0.06 |
| D-360 | The correction of the review is merged when CI is green and read by the review before 0.3.1 | `merge_when_green_read_before_release` 0.88 (0.86); a narrow review of the rewrite now 0.11 |

**Tested**

- `strings.test.ts`: 15 templates with expressions, run before and after (`toString`, escapes, nested templates, a computed key, a piece that is there twice); what stays (short pieces, tags with and without expressions, a type, half a surrogate pair, `with`); so many strings and no more, the longest first, ties by place.
- `typescript.test.ts`: five more shapes through the compiler (267 in all) and the text of the six places where a string must stay; no shape stops with strings encrypted.
- `budget.test.ts`: the catalogue alone (how many, which, within the budget, the budget used, the same at every run, says the same); with `eval`; in a bundle (the marker lists its files, the strings do not depend on the marker or on the Build id, a file with room is not taken again, another file keeps its strings). After the review: the one longest string is tried, the search goes on until the budget is well used, and seven tests of which file holds what is planted.
- `cli.test.ts`: the three tests of 48a's rule now say the new rule; one more for a file where no string fits beside what is planted; the report.
- Each new rule broken on purpose: 17 changes, each turned a test red.
- 700 generated modules with 6,900 templates (pieces with escapes, new lines, other alphabets; expressions with `toString`, `valueOf`, `Symbol.toPrimitive`, nested and tagged templates), half of them with a budget that holds only some strings: every module exports the same before and after.
- The scripts of the review of 48a again: 116 TypeScript shapes (none fails), 594 JavaScript runs (only the 16 that are errors of syntax in both), strings (76 cases), two scripts on a page.

**What changed for the tests that were there**

- Two tests ran a whole protected script in a bare `node:vm` context. Their file had no encrypted string before, because all of them were over the budget; now it has some, and the decoder asks for `atob` and `TextDecoder`, which every browser has. Those two contexts have them now. The context that runs the beacon's statement alone stays bare (the review).
- One test compared the globals of a planted script with those of the script hardened alone. Alone, the file has no need to leave room and keeps more strings, and each string of a classic script is a variable of the page. It compares with the same file without the beacon's line now.
- "The default test bundle holds the Canaries for every seed" passes unchanged.

**Honest limits**

- A piece of fewer than three characters in a template with expressions stays plain; a string literal of that length is still encrypted.
- A tagged template stays plain.
- The longest strings go first, not the ones that matter most: Harden cannot know which they are. The command line has no way to set the budget.
- How many fit is found by at most four tries. The search ends at 85 % of the room: some strings that would still fit stay plain.
- A small file that holds what is planted gives up all its strings: in the tool's own test module (gzip 0.8 KB) the Canaries and a marker are more than the whole budget. That is as before this slice.
- In a run without a marker the file that holds the Canaries keeps fewer strings than it could (D-358): by the size of a marker, about 250 bytes (gzip) with 8 files of hashed names and about 500 with 32.
- How many files the marker lists can depend on the Build id where the room ends within a few bytes of a file's name (one bundle of 256 generated ones, at the release before this slice too). That is the marker's line; the strings and every other byte do not depend on it.
- A bundle of many files that each have a part of their strings and are too small for what is planted costs one more pass over each of them, until the file that holds it is found.
- The real marker may be a few bytes larger than the one the room was measured with. The estimate asks for a tenth less than the room; where that is not enough the marker lists one file fewer, and the report says so, as before.
- A TypeScript file with encrypted strings still does not pass a strict type check (`"light" as const` is a variable then).
- **The correction of the review of 48b has been read by no second reviewer** (D-360). It is in the scope of the review that D-333 and D-351 require before 0.3.1 is proposed. Jev's gate on the corrected diff said `escalate` at low confidence (safe to apply 0.45; all 9 claims about the code verified).

**The review of 48b, and what was done**

One independent reviewer read the diff, ran what it reported (256 generated bundles, 594 runs of single files at several budgets, 700 templates, the mutations below) and found no output that behaves differently and no file over its budget. Seven findings, all confirmed here with the reviewer's scripts before anything was changed, each corrected with a test that was seen failing first.

| | Finding | Correction |
|---|---|---|
| 1 | **A promise broken.** The marker listed fewer files than before the slice, or none, in 12 of 256 generated bundles: a file that had filled its budget with a part of its strings counted as full, so the Canaries went on to a small file where the marker had no room; or a file gave up its strings for the Canaries and the marker still did not fit whole | D-359: the holder is the file that held it before the slice (point 5 above). In the same 256 runs, compared with the release before: 0 list fewer files, 0 have another holder, 118 have more strings encrypted and 1 has fewer (a run without a marker, in which the room of one is kept: D-358) |
| 2 | A file kept every string plain although its longest fitted: the first estimate said "none" and nothing was tried (3 of 196 generated files) | The one longest string is tried before "not one fits" is said: 0 of 196 |
| 3 | Four rules could be broken without a test noticing: one try only, the search stops at the first number that fits, a file taken again is kept when the marker lists no more for it, a file taken again is always kept | Tests for each: two files where the first number tried is too many and the first that fits leaves room; a bundle whose marker lists more when the strings give way, and one whose marker lists no more (a path of 1,600 digits) |
| 4 | A test said "keeps the strings that fit" and never reached that branch: its small module gives up every string for all seeds | The test says what it tests; the other branch is in the tests of a file that keeps some |
| 5 | `atob` and `TextDecoder` were given to a context that runs the beacon's statement alone, which needs neither: no test ran the beacon in a bare context any more | That context is bare again; only the two that run a whole protected script have them |
| 6 | Documents: the marker's size (250 bytes was the figure for 8 files; 32 take 500), the rule for two strings of one length, and the sentences that findings 1 and 2 made untrue | Corrected here, in `MEMORY.md` and in the source comment |
| 7 | A string in an ambient declaration was encrypted (`declare const mode = "production"`, and what stands in `declare module`, `declare global`, a declared namespace or class): the compiler takes a literal there (TS1254) and Harden could not read its own output. Partly older than this slice | Such a string stays: nothing of a declaration runs, there is nothing to hide in it. One more shape through the compiler (268), and the text of five places |

After the correction each new rule was broken on purpose (24 changes): 18 turned a test red. Six change nothing in what is written and are there for the cost and for the reader: the second walk passes over a file that the first already asked, and over a file without strings; a file that was taken again is not asked a second time for the marker; a holder whose marker is whole is not taken again; one string is not tried where one is known to be too many; a declaration file is already a skipped file. The reviewer's scripts were run again: 0 of 48 and 0 of 256 bundles list fewer files than the release before, 0 of 196 files keep every string plain although one fits, 0 of 660 runs are over the budget or differ from run to run.

## 48c. A file nested too deep

**Status:** built 2026-12-24, D-355, D-361 to D-366. Reviewed by one independent reviewer and corrected (at the end of this section).

**Why**

A file whose syntax is nested deep ended the run with `parse error: Maximum call stack size exceeded`. The parser, the passes and the printer of Babel walk a tree by calling themselves, and the stack of the thread that Node starts with is about one megabyte. The message named neither the cause nor a way out, and "parse error" was wrong: the file is good JavaScript.

Measured with the command in a fresh process (Node 22.23.5, Linux), all by the reviewer and four shapes again by me:

| Shape | The first thread reads | and stops at |
|---|---|---|
| Terms joined by `+` | 1,320 | 1,350 |
| `&&`, `? :` | 1,280, 1,370 | 1,320, 1,410 |
| `else if` | 1,740 | 1,790 |
| Calls inside calls, arrays inside arrays | 370, 395 | 390, 410 |
| A chain `a.b().b()…` | 650 | 680 |

A process that has run for a while reads about twice that, because compiled code takes less stack. The first version of this table was measured so and was wrong for the command.

Minified bundles with 2,000 to 5,000 terms joined by `+` exist: a template compiled to a concatenation.

**What is built**

1. **The command does its computation again in a thread with a larger stack** (D-355, D-361). The computation is one function of plain data (`compute` in `src/deep.ts`): the engine for the whole bundle and, with `--integrity`, the wrapper of each file. When it met a stack overflow, the same function is called again in a worker thread with a stack of 64 MB, with the same input, seed and Build id, and its result comes back as a message. Reading the folder, the notes, the checks, writing, registering and the report happen once, in the first thread. One line on the error output says that the bundle is read again and names the files.
2. **Every stack overflow that is caught counts, by the name of its text** (`src/stack.ts`, D-364). The engine never throws, so it catches one in several places: where a file is hardened, and in two places that answer by a guess for a text too deep to walk (which files a script loads; whether a text is a module). Each of them puts it on a list, and the command reads the bundle again when the list grew, also where no file of the result says so: a file that is left as it is with `--map`, a script file that is not protected and a script written inside a page are read only for what they load, and the guess is not the answer of a larger stack. The note names the file, or the page of the script.
3. **A file that is to be protected never goes out on a guess** (D-365). Where it filled the stack in any reading, also only in the one that asks how files load each other, the engine gives it the result of a file that is too deep. A page, or a file that is left as it is, is another matter (D-366): where one stays unread, because it is too deep for the thread as well or because the system gives no thread, the run goes on as the release before did, and a line on the error output says what is not known, what may not work and what to do. `--map` stays a way out.
4. **A file still too deep fails the run in plain words** (D-362): exit code 1, nothing written or registered, and a message with the file, the cause and the two ways out (split the expression, or `--map`).
5. **The engine stays synchronous** and returns what it returned. A file that ended with a stack overflow has `tooDeep: true` beside its error, and the error says "nested too deep for the stack of this thread" where it said "parse error". Who calls `harden` or `hardenBundle` from their own code decides what to do with that; the thread is the command's.
6. **A stack overflow in a reading of a file ends the reading.** A file that is no module is read as a script and, where that fails, as a module. A script too deep failed the first reading, and the second answered for it: with `'with' in strict mode` for a script that only a script can be, and at the edge of the stack possibly as the module that it is not, with its top-level names renamed. The same holds for the second reading: a module that awaits at its top fails as a script at once, and the reading as a module is the one that fills the stack. Both are in the release before as well.

What the thread reads with a stack of 64 MB, and what the whole command takes:

| Shape | The thread reads | The command, 16,000 levels |
|---|---|---|
| Terms joined by `+` | about 89,000 | 2 s (`"a"+"a"…`), 4 s (seven short texts), 12 s (every text another) |
| `&&` | about 90,000 | 1 s |
| `? :` | 64,000 (more not tried) | 1 s |
| `else if` | 32,000 (more not tried to the end) | 20 s (32,000: 67 s) |
| Calls, arrays | about 26,000 and 28,000 | 1 s |
| A chain of calls | about 45,000 | 1 s |

4,000 levels, what a large compiled template has, take 1 to 2 s for `+` and `else if`.

**Decisions**

| | Decision | Jev |
|---|---|---|
| D-355 | Again in a thread with a larger stack when a file ended with a stack overflow; the engine stays synchronous (decided with 48b) | `again_in_a_thread_when_too_deep` 0.84 (0.81) |
| D-361 | What is done again: the computation, with the same input, seed and Build id; everything else happens once in the first thread | `computation_again_in_thread` 1.00 (1.00); the whole command again 0, only the deep files 0 |
| D-362 | A file too deep for the thread fails the run, with the cause and the ways out | `run_fails_with_plain_words_and_the_way_out` 0.93 (0.92); left as it is with a warning 0 |
| D-363 | The compiled-output test job: a link named `node_modules` beside its build folder, so that a thread that Node starts on a compiled file finds what the file imports | `link_beside_the_build_folder` 0.87 (0.85); the link and a step for the packed command 0.11; leave the test file out 0.02 |
| D-365 | After the review: a file that is to be protected and filled the stack only while it was read for how it loads | `engine_says_too_deep` 0.99 (0.99) |
| D-366 | After the review: a page or a file left as it is that stays unread | `go_on_and_warn_truthfully` 0.97 (0.96); fail the run 0; careful for the whole bundle 0.01 |
| D-364 | A stack overflow that is met only while a text is read for what it loads (a file left as it is with `--map`, a script in a page): the bundle is read again all the same, and the note names the text | `read_again_and_name_the_text` 0.54, **confidence 0.46, low**; only for a file whose protection ended so 0.25; not for files left as they are 0.15; as built with a note that names nothing 0.02. Followed; the owner is told with the pull request |

Requirements contradicted: one, with D-364: "users who left a deep file as it is with `--map` still get a successful run" (the documents of 0.3.0 told them to). Reading again adds a way to fail that the release before did not have: the thread. Met by item 3 above: where every file that is to be protected was read, a thread that fails does not fail the run. Measured for such a bundle: the second reading takes 0.4 to 0.8 s whatever the file is (4,000 to 200,000 terms, 20,000 or 400,000 arrays), because a file that is left as it is is only parsed, and the result was the same bytes with and without it in six of six cases.

On D-363 I did more than Jev picked and say so: the packed command is also asked to read a file 20,000 levels deep in the workflow "Compatibility" (`tools/sdk/compat/installed.mjs`). The reason: how large the stack of a thread can be made is the system's and the Node line's business, and the compiled-output job runs on Linux with one Node line only; that workflow runs on Node 22.12, 22, 24 and 26 and on Windows.

**Tested** (`packages/harden/test/deep.test.ts`, 28 tests, and `deep-wrapper.test.ts`, 2; written first, and seen failing except those that say what must stay as it was)

- The engine: the file says `tooDeep` and "nested too deep", is passed through unchanged, and a file with a syntax error is still a parse error; neither reading of a file is answered for by the other; a file that was too deep only while it was read for how it loads is too deep; 71 depths around the edge of the stack, each read whole or too deep; every stack overflow of the engine is on the list once.
- The computation: the thread reads what the first thread cannot, with the same bytes thread after thread; a bundle that the first thread reads is the same bytes in both, wrapped and refused by the wrapper too; a text 400,000 deep ends in the thread with the file's error and no exception; a page, a file left as it is and a script that is not protected are named; which files are wrapped, and nothing where the command stops before the wrapper; a file whose wrapper met a stack overflow is too deep whatever the wrapper guessed; a thread that ends with an error rejects with it.
- The command: exit 0, one note, one document with `--json`; one seed, given or derived, and one Build id, registered once, in the marker, the Canaries and the Manifest; `--integrity`; a file too deep for the thread fails the run and nothing is written; `--map` works, and what stays unknown is said; no thread for a bundle without such a file; the thread gets the whole job (sources, pages, file names, profile, allowlist, map); a thread that fails, with and without a protected file that is too deep.
- Rules broken on purpose: 52 changes by me and 52 by the reviewer. What no test notices: a stack of 48 MB where the constant says 64, and the listener for a thread that ends without a word (no input is known that does that).
- On Node 22.12.0 as well: there the module is read as TypeScript only with a flag, which the test project gives its processes (`vitest.config.ts`, Jev `flag_in_the_test_configuration` 0.98, 0.98; CI found it). The published file is JavaScript and needs none.
- The compiled run (`tools/sdk/vitest.dist.config.ts`): the same tests on the compiled files, the thread started on the compiled `deep.js`. The load guard reaches a thread that is started on a file (tried: a source module imported there is refused).
- The packed command, installed from the tarballs into a folder with a space in its name: reads a file 10,000 arrays deep, says so, and the bundle runs as before (`installed.mjs`, a step of its own).
- By the reviewer: 1,500 generated bundles through the engine and 600 folders through the command, against the release before: no byte differs and no thread is started (500 and 200 of them again after the correction); 500 bundles in the first thread and in the other: no byte differs (200 again); 25 shapes at three times the depth of the first thread's edge through the command: all protected, and what can be run prints the same.

**Honest limits**

- Reading again costs the time of the first reading, and the deep file itself is slow: for terms joined by `+` and for `else if` the time grows with the square of their number (64,000 `"a"+"a"…` take 25 s, 64,000 of seven short texts 84 s). Nothing is said while it runs, after the one note.
- Beyond some 25,000 levels the run fails for calls and arrays, beyond some 11,000 for functions inside functions. The stack is not a setting.
- A text that is read only for what it loads and is too deep for the thread as well stays unread. What it loads can then break, as in the release before: a library that a worker loads with `importScripts` while a page loads it as a module has its functions renamed, and a script that it adds to a worklet has strings that nothing decodes there. Harden says that this may be so and does not know whether it is. Such a text is read twice at every run, and the lines are printed at every run.
- The list is one for the thread. Two computations at the same time in one thread do not exist today (the engine is synchronous); if they did, each would see the other's.
- What comes back from the thread is a copy: twice the memory of the result for a moment.
- On a system that refuses a thread of that size the run ends with "the bundle could not be read with a larger stack" and what the system said. Seen on none; Windows and the four Node lines are asked by CI.

**The review of 48c, and what was done**

One independent reviewer read the diff, ran 52 changes of the code against the tests and the comparisons named above. Six findings, all reproduced by me and corrected test first:

| | Finding | Correction |
|---|---|---|
| 1 | **Wrong output with exit code 0.** Within about 16 levels at the edge of the thread's own stack a file overflowed the reading that asks how it loads and passed the rest: a script of a worklet got strings that it cannot decode. The release before ended that run with exit code 1 | D-365: such a file is too deep, in the engine. The reviewer's scan of 31 depths: 8 were wrong, now none |
| 2 | A deep module that awaits at its top was still reported with the syntax error of its first reading | The second reading ends the reading as well (`babel.ts`) |
| 3 | "The first reading stands" was not safe, and its line said that it was: a module in a circle of imports stopped (the file itself was unread), a worker's library was renamed, a worklet's script had encrypted strings. The bytes are those of the release before, the untrue line was new | A protected file that is unread fails the run (D-365); for the rest the line says what may not work (D-366) |
| 4 | Where the thread could not read such a text either, nothing said so | The same line |
| 5 | The numbers of the first thread and of the thread were two to three times too high here, in `docs/harden.md` and in `CHANGELOG.md` | Measured again with the command; corrected |
| 6 | Tests that would not have noticed: the thread given another job, a false line beside a true one, the seed that Harden derives, and titles that said more than the test | Tests of the whole job, of every line, of the derived seed; a depth of 10,000 instead of 20,000, which was near the thread's limit |

The correction has been read by no second reviewer. Jev on the corrected diff: review `escalate` (composite 0.73, safe to apply 0.52), gate `escalate` (composite 0.78, safe to apply 0.53, 11 of 11 claims verified). The review of everything unread (slice 47, the corrections of 48a, 48b and 48c) is the next piece of work, before any new slice (D-367, Jev `merge_when_green_and_review_all_unread_next` 0.80, 0.77).
