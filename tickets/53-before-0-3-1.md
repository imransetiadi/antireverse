# 53. What two reviews found before 0.3.1

**Status:** 53a merged (PR 102); 53b built. Plan: [plans/2026-12-24-slice-53-before-0-3-1.md](../plans/2026-12-24-slice-53-before-0-3-1.md). Decisions D-368, D-400 to D-412 and D-414 to D-419.

## Why

Four corrections had been read by nobody but their author: what slice 47 did after its last review, and the corrections of the reviews of 48a, 48b and 48c (D-333, D-351, D-360, D-367). They are all in 0.3.1, and a version on npm cannot be taken back. Two independent reviewers read them (D-368: one the pages, the loading, the hashes and the deep files; one the names, TypeScript, the printer and the file that carries what is planted). Each ran Harden on generated input against the release before, broke the rules on purpose, and showed every finding in Chromium, Node or the TypeScript compiler.

Nineteen findings, all reproduced here. Almost all of them are wrong in 0.3.0 as well; none was made by the corrections alone. They are corrected in two pull requests before 0.3.1 is proposed to the owner (D-400).

## 53a. Wrong code, or a page that stops

Exit code 0 in every row of this table, unless it says otherwise.

**Names and strings**

| Written | What went wrong | Now |
|---|---|---|
| `switch (list.some((item) => item === kind)) { default: let kind = … }` | The value of a `switch` stands outside its cases. Babel ties a closure in it to the `kind` of the case: "Cannot access … before initialization" | A name that the value reads and a case declares stays (D-403) |
| `enum Size { "Small" = 1, Large = Small * 2 }` beside a `const Small` | Only members written without quotation marks kept their name: `Large` was computed from the constant | A member written as a string keeps it too |
| `enum Route { Home = base + "/home" }`, `const enum …` | Only a string that is the whole value stayed. A variable in it makes the compiler write a way back from the value to the name (one key more), or refuse a `const enum` | Every string below a member of an enum stays, and that of a `const` that the member reads (D-412) |
| `(eval as any)("hidden")`, `eval!(…)`, `(<any>eval)(…)`, `eval satisfies …` | The compiler leaves `eval(…)`, a direct call that reads locals by name; their names had changed | Such a file keeps its names, like one with `eval(…)` |
| `declare global { interface Window { … } }`, `declare module "./x" { interface Shape { … } }` beside a class of that name in the file | The interface adds to a type outside the file, and got the new name of the class. The compiler refuses the output | What is declared in a declared block keeps its name in the whole file (D-402) |
| `({ size }: Box) => typeof size` as a type, also in a method, a constructor, an overload | Babel knows no scope for the parameters of a type: `size` was tied to a local outside. The compiler refuses the output | Names that a pattern or a rest binds in a signature stay |
| `(box?.inner)!.n` | Printed as `box?.inner!.n`, which does not throw where the source does | The parentheses stay |
| `constructor(protected override readonly size: number)` | Babel's printer drops `override`: refused where `noImplicitOverride` is on | Printed (D-405) |
| `f((a &&= 2), ([b] = [3]))` | The printer leaves out parentheses that the language does not ask for, and the parser of Node 22 does: "Invalid destructuring assignment target". The rest of the file with it | A destructuring assignment that is an argument, but not the first, keeps its parentheses, and any in `import(…)` (D-404) |

**How files are loaded**

| Written | What went wrong | Now |
|---|---|---|
| `globalThis.registerProcessor("p", P)`, `(0, registerProcessor)(…)`, `registerProcessor?.(…)`, `.call`, `.apply` | Only the plain call was a sign of a worklet. The strings were encrypted, and a worklet has no `atob`: the sound stopped | Every form in `src/calls.ts` counts (D-406) |
| A file that imports the one that registers (`addModule(url)` with an address that is computed) | Its strings were encrypted, in the same worklet | Where a file registers while it is loaded, at its top and under no condition, no page can load it: what imports it is a worklet's too, with what that imports (D-409) |
| `importScripts(new URL("lib.js", self.location.href))`, `.apply(null, ["lib.js"])`, `importScripts?.(…)`, `` importScripts(`${origin}/lib.js`) `` | Only a string that is an argument itself was seen: a library that a page also loads as a module had its names changed for the worker | Every string in the call, and every piece of a template there, may be an address of a classic script (D-410) |
| `context.audioWorklet?.addModule("setup.js")`, `navigator.serviceWorker?.register(…)`, `new self.Worker(…)` | Only `a.b(…)` and `new Worker(…)` were seen. A worklet's file that registers nothing itself had its strings encrypted, and the sound stopped | Read like the forms of the other calls |
| `<iframe srcdoc="&lt;script src=…">` | A page written with references was not read | The text of a page with `srcdoc` is decoded and searched for signs of a classic script, up to four frames deep (D-407) |
| An import map in an `<svg>` with a `src` attribute | In a picture `src` is no address: Chromium reads the text of the map, Harden did not. A circle of imports went unseen and stopped | It counts there |
| `<svg><title><base href="/x/"></title></svg>` | HTML starts again in the title of a picture, so the `<base>` counts for the page. Another file was taken for a module | Where a `<base>` stands in a picture, a sign of a module counts only where both places are one file |

**Hashes, words, labels**

| Written | What went wrong | Now |
|---|---|---|
| `"\x73\x68\x61\x33…"`, every character of a hash as an escape (javascript-obfuscator writes every string so) | A file without the letters `sha256` was passed over before its escapes were read: the page refused the script | Any text with `&`, `\` or `%` in it is read in full |
| `Unencoded-Digest: sha-256=:…:` in the `_headers` file of a bundle | Chromium refuses a script that has another digest | Such a digest counts as a hash |
| "the bundle is read again with a larger stack", printed where no such thread could be made; `index.html: nested very deep`, for a script inside it | Untrue lines | "Harden tries again with a larger stack"; "a script in index.html" |
| "Files with mangling only" in the Console | Untrue for a file that has a part of its strings encrypted, and for one that kept its names | "Files not fully protected", in the report of the command as well (D-408) |

The tests that the reviewers missed are written too: a second `<!--` in a script that holds one, all open pictures closed by a `</p>`, hashes with `\u{0002d}` and with a line that goes on after `\r\n`, a page with two deep scripts named once, an `addModule` that climbs above the top, a stack overflow met only when a text is read as a module.

## Decisions

| | Decision | Jev (probability, confidence) |
|---|---|---|
| D-368 | Two reviewers, by area, for everything unread | `two_reviewers_by_area` 0.88, 0.86 |
| D-400 | Two pull requests, both before 0.3.1: first wrong code and broken pages, then the file that carries what is planted | `code_and_loading_then_holder` 0.62, 0.56 |
| D-401 | Which importers of a file that registers count as a worklet's: all, unless the file asks first whether it runs in one. **Replaced by D-409 after the review** | `importers_unless_it_asks` 0.79, 0.76 |
| D-402 | What is declared in a declared block: the name stays in the whole file | `name_stays_in_the_file` 0.76, 0.70 |
| D-403 | A name that the value of a `switch` reads and a case declares stays | `names_in_the_value_stay` 0.50, **confidence 0.37, low** |
| D-404 | The parentheses are always written from the second argument on | `always_from_the_second_argument` 0.61, 0.53 |
| D-405 | `override` is printed through the field for `public`, `protected` and `private`, which the printer writes as it is | `print_through_accessibility` 0.92, 0.90 |
| D-406 | A list of the forms of a call, one module for both uses | `listed_call_forms` 0.57, confidence 0.48, low |
| D-407 | `srcdoc`: the decoded text is searched without the rules of a page, for signs of a classic script only | `liberal_scan_of_decoded_text` 0.50, **confidence 0.40, low** |
| D-408 | The label | `files_not_fully_protected` 0.77, 0.72 |
| D-409 | After the review: only the importers of a file that calls the global function while it is loaded, at its top level, under no condition, and not by a name that the file declares itself | `only_a_call_that_runs_at_load` 0.98, 0.98 |
| D-410 | After the review: which addresses `importScripts` is given. Strings and pieces of templates in the call; an address in a variable is a named limit | `pieces_in_the_call_and_a_limit` 0.37, **confidence 0.24, low**; every string of the file 0.27, following constants 0.29 |
| D-411 | After the review: `this.importScripts(…)` and `this.registerProcessor(…)` never count | `this_never_counts` 0.62, 0.52 |
| D-412 | After the review: the strings of a constant that a member of an enum reads stay | `keep_strings_of_constants_an_enum_reads` 0.86, 0.82 |

No requirement was contradicted. The four picks of low confidence were followed. D-403, D-406 and D-407 err to the side that keeps a page working and cost a name or a string that stays readable; D-410 leaves a limit. The owner is told with the pull request.

## Tested

- 53 tests written first and seen failing, 36 more for the review's findings, and further ones for what a broken rule did not turn red. The bank of TypeScript files has 297 shapes: each is compiled strictly (now with `noImplicitOverride`) before and after Harden, and runs to the same result.
- Rules broken on purpose, before the review: 70 changes of the new code. 20 passed all tests at first; tests were written for them. One is left that changes nothing (an address of a `<base>` that is no web address is dropped a step later all the same), and one showed a branch that repeated what the printer does; it is taken out. After the review: 37 changes of what was corrected, of which 9 passed at first; now each turns a test red.
- The reviewers' own scripts again, in Chromium, Node 22 and the compiler: every finding of 53a is gone. What is still different is under the limits.
- Generated input: 1,735 modules and 5,343 scripts run to the same result before and after Harden, and none is refused by Node 22 (36 were, before). 500 generated pages, 300 pages with hashes and 450 with import maps in pictures in Chromium: no module that is none, no hash missed. 251 bundles and 61 runs of the command give the same bytes as the tree before the change.
- Reading every text with a `\` in it in full costs 7 ms for each MB of a real bundle.

## Honest limits

- **What a script does to the page while it runs is not seen:** `document.querySelector("base").href = …`, an import map that a script adds or writes with `document.write`. An import map inside `srcdoc` is not followed either. The files that only such a map ties together can be a circle that Harden does not know.
- **An address in a variable:** `const url = "lib.js"; importScripts(url)`, a list with `forEach`. Where a page loads that library as a module too, its names change and the worker stops. Without such a page nothing breaks.
- **A worklet under another name:** `const add = registerProcessor; add("p", P)`, `const g = globalThis; g.registerProcessor(…)`, `registerProcessor.bind(…)`. Load such a file with a plain address (`addModule("worklet.js")`), or leave it as it is with `--map`.
- **The entry of a worklet** that imports a file which registers in a function, under a condition or in a `try` is not known as a worklet's when `addModule` gets a computed address. Its strings are encrypted and it stops, as in the release before. The other way round would make a whole app plain.
- A file that calls a function of its own named `registerProcessor`, `registerPaint`, `registerLayout` or `registerAnimator` keeps its strings plain, and so do the files that it imports. The report says so for each.
- `this.importScripts(…)` at the top of a worker is not read as the global function.
- In the page of a `srcdoc` only the addresses of the script tags are read, not what a script in it starts.
- Babel does not read a member of an enum in brackets (`enum Size { ["Small"] }`): the run ends with a parse error, as before.
- A hash that stands in a file as an array of numbers, or inside other base64, is not found.
- Names stay readable where the table says "stays": a member of an enum, the name in the value of a `switch`.

## The review of 53a, and what was done

One independent reviewer read the diff and ran it: 505 bundles of installed packages with the same bytes before and after, 13,302 programs with shadowed names (5,297 wrong before, none after), 325,000 printed expressions, 1,197 types of functions, 83 changes of the code against the tests. Nine findings, all reproduced here and corrected test first:

| | Finding | Correction |
|---|---|---|
| 1 | **A step back, exit code 0.** A method `this.registerLayout(…)`, or a function of the app's own named `registerProcessor` as chart and audio libraries have, made every file of an ordinary app plain | D-409, D-411 |
| 2 | **A step back.** The same for a file that asks with `typeof AudioWorkletGlobalScope`, or registers in a `try` | D-409: nothing is asked for by name any more |
| 3 | `audioWorklet?.addModule("setup.js")` was not seen, nor `serviceWorker?.register(…)` and `new self.Worker(…)` | `isMember` and `memberOf` of `calls.ts` everywhere |
| 4 | A template in `importScripts(…)` | D-410 |
| 5 | A member of an enum that reads a constant of the file | D-412 |
| 6 | `import((a += "x"), ([b] = [3]))` lost its parentheses: the only form in 325,000 that Node 22 still refused | `setRight` |
| 7 | **A step back.** A page with `srcdoc` and 130,000 written-out script tags ended in an error of the runtime | Added one by one |
| 8 | **A step back in protection.** `switch (action.type)` kept a local `type` | The name of a property does not count |
| 9 | `(a?.b)!.c` was printed `a?.b!.c` | The parentheses stay |

Also corrected: a tree that is printed twice said `override` twice (nothing prints twice today); four sentences here and in the documents that said more than was true.

The reviewer's scripts were run again on the corrected tree: findings 1 to 9 are gone, and of 58, 25 and 28 written TypeScript files, 60,000 printed expressions and 1,936 programs none is wrong or worse than before.

The corrections of this review were read by no second reviewer. Jev on the corrected diff: review `escalate` for low confidence only (composite 0.75, safe to apply 0.72, correctness 1.78 of 2, no defect named); gate `escalate` (composite 0.74, safe to apply 0.58, the lowest for `scripts.ts`). Of eleven claims nine were verified; the two it doubted (an optional call does not count; tags are added one by one) were verified at 0.77 and 0.86 when the code itself was given as evidence, and each has a test.

## 53b. The file that carries what is planted

Three findings of the first two reviews (B9, B10, B11), and what turned up while they were corrected. All of it is about the one file that carries the Canaries, the Clone Beacon and the integrity marker (slices 48a and 48b), here "the carrier".

| What went wrong | Now |
|---|---|
| **The list of the marker depended on the Build id.** The strings of the carrier fill the room that a marker leaves, measured with an id that names no Build. The id of the run is new each time, and 24 digits pack a little better or worse than 24 others. In 6 of 368 generated bundles whose carrier had a part of its strings, some ids found the room a byte too small, and the marker listed one file fewer | 12 bytes are spared for the id (`SPARE_BYTES`, D-414). Of 1.43 million ids none weighed more than 7 bytes more; the worst that the review could build, 8. None of 536 such bundles loses a file now, with 200 ids each |
| **The Canaries moved on, and the file lost its strings.** Where a marker has no room for its whole list, the strings of the carrier give way. A file that a minifier wrote as Harden prints is then the text that it was: "not protected", and nothing is planted into it. The Canaries went to the next file (26 of 572 bundles made for it), and the first shipped without one encrypted string (13) | The strings give way only where the file then still holds the Canaries (D-415). In 527 such bundles none moves and none is left without strings |
| **The walk was slow.** Each file with a part of its strings was hardened again, up to six times over, to ask whether it holds what is planted. 3,200 small files took 79.5 s; the tree before slice 48b took 13.7 | The text of a file without one encrypted string is kept from the first pass and asked first: no room there, no room with strings (D-416). One gzip for each file, and the list of files is looked up once: 11.7 s |
| **The run failed although a file had the room** ("no protected file can hold the planted statement"), in 24 of 2,074 generated bundles of minified files. Such a file holds the Canaries beside some strings, but not the Canaries, a marker and one string. The documents promise that a marker never fails a build | When no file is left, the marker gives way (D-417) |
| **One file was chosen and another planted into.** The planting began again at the first path. It took a file that the walk had passed over, because that one had room for the Canaries but not for a marker; the chosen file had given up its strings for nothing, and its report was untrue. Found by the review, in 82 of 189 bundles made for it | The planting is told which file (D-418) |

**How the carrier is found** (`hardenBundle` in `engine.ts`):

1. The first file by path that holds the Canaries (and the beacon): as it is; or, where its strings fill its budget in part, hardened again with the Canaries and a whole marker counted.
2. None: the first that holds all its strings, and holds the Canaries when some give way to them and to a whole marker.
3. None: the marker gives way. The first that holds the Canaries as it is; else the first of those asked in 1 and 2 whose strings give way to the Canaries alone.
4. In that file: where the marker would list fewer files than it could, the strings give way to it, if it then lists more and the file still holds the Canaries. First with the spare bytes counted, then without.

**Decisions** (D-413 is not used: the other half of this slice was a count in Shield that slice 52 corrected first, D-387)

| | Decision | Jev (probability, confidence) |
|---|---|---|
| D-414 | The room of a marker is measured with 12 spare bytes | `spare_bytes` 0.76, 0.71 |
| D-415 | The strings give way to a marker only where the file still holds the Canaries | `stay_unless_the_lighter_file_holds_them` 0.81, 0.77 |
| D-416 | The text without encrypted strings is asked first | `ask_the_version_without_strings_first` 0.96, 0.95 |
| D-417 | The marker gives way after all files were asked, not at once in the file in turn. **Against Jev** | `at_once_in_that_file` 0.41, confidence 0.29, low, with the requirement "bundles that work today keep the file that carries the decoys" contradicted; `last_resort_after_all_files` 0.34 |
| D-418 | After the review: the planting is told which file was chosen | `tell_the_planter_which_file` 0.78, 0.74 |
| D-419 | After the review: before a marker loses its list, the spare bytes give way | `try_without_spare_bytes_first` 0.95, 0.94 |

D-417 goes against Jev's pick for the reason that Jev names itself. Both ways were built and run on the same 2,074 bundles: both let all 24 failing runs pass. "At once" moves the Canaries in some 18 bundles that passed before, to a file where the marker lists nothing, and lists 1,386 files where 1,433 were listed. "After all files" listed 1,456 where 1,462 were listed; what was missing were the spare bytes, and D-419 gave it back.

**The review of 53b.** One independent reviewer compared the first version with 53a on 9,115 generated bundles and 45,601 budgets byte by byte: nothing that passed fails, no file is over its budget, no file other than the carriers differs, and every report was true but for the finding above. Six findings, all reproduced and corrected, code test first:

| | Finding | Correction |
|---|---|---|
| 1 | One file was chosen and another planted into (since 48b) | D-418 |
| 2 | **A step back.** Where the marker gave way, a file whose strings had to give way came before a later one that held the Canaries as it was | Step 3 asks the second first |
| 3 | The ticket gave one cause for a shorter list where there are two | D-419 takes one away, the other is under the limits |
| 4 | The limit about Build ids was too narrow | Below |
| 5 | A carrier can lose its last encrypted string to the spare bytes | Below |
| 6 | Four broken lines turned no test red, three of them in Shield | Tests written |

The corrections of this review were read by no second reviewer; the reviewer's own scripts were run again on the final code, with the numbers below. Jev on the final diff: review `review` for low confidence only (composite 0.77, safe to apply 0.69, correctness 1.72 of 2, no defect named); gate `escalate` (composite 0.71, safe to apply 0.48, the lowest for `engine.ts`). Of eight claims seven were verified. It doubted that no file is planted over the budget; with the code itself as evidence it verified that at 0.46, and none of the 7,287 bundles below is over its budget.

**Tested**

- 11 tests written first and seen failing, in `budget.test.ts` and `holder-walk.test.ts` (which counts how often a file is hardened again; no clock), 5 for rules that a broken line did not turn red, and two for the count of Shield.
- 26 rules broken on purpose in the final code. One is left that no test turns red: a list that is one file longer without the spare bytes may be taken in the round that counts them.
- The final code against 53a on 7,287 generated bundles, about half of them of minified files alone: 43 that failed pass, none that passed fails, and in 5 the marker lists fewer files (below).

**Honest limits**

- Where the marker does not list every file, a Build id that packs worse can still leave one file fewer in the list. No bytes are spared there: that would cost a file in many runs to spare one in few.
- D-415 has a price: a minified carrier keeps its strings and its Canaries, and the marker lists what fits beside them, where 53a went on to a file that listed more. In 5 of 7,287 bundles, and in 295 of 793 made for it (in 260 of them it lists none). Against the tree before slice 48b no file is lost.
- In about one of 160 bundles the spare bytes cost the carrier its only encrypted string: the decoder no longer fits.
- Where the marker has given way (3), the strings take the room, and the marker often lists nothing. The report says so.
