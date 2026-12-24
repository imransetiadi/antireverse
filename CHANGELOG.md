# What changed in Shield, Guard and Harden

`@antireverse/shield-node`, `@antireverse/guard` and `@antireverse/harden` share one version number and are published together. Install the three at the same version. A minor version adds and corrects; what your code calls changes only with a major version. When a version was published, and from which commit, stands on its npm page.

## 0.3.1

### Upgrading

- **Upgrade if a page of yours loads more than one script that is no module**, as Webpack makes them, or if a string in your bundle begins with a byte order mark. Harden could break such a page. `--test` shows it only when your test opens the page.
- **Upgrade if you gave Harden a minified build.** Until now such a file went out unchanged, because the names that Harden gave were longer than the minifier's, and a run that had to plant Canaries ended with exit code 1. It is accepted now, in less than a second where it took a minute. Leave the minifier of your bundler on.
- What Harden writes looks different: one line without indentation. A name of one or two letters stays as it is, and so does a variable that is exported where it is declared (`export const SKUS = …` is no longer split into two statements). Nothing that your code calls changes.
- The build step may stop where it did not before: Harden ends with exit code 1 when a file of the bundle holds the hash of a script that it changes, as for `integrity="sha384-…"`. A browser would have refused to run that script. Write the hashes after Harden. A hash in a comment of a page stops the run as well: take the comment out.

### @antireverse/shield-node

- `shield.stats().dropped` also counts the Events of a batch that the API refused because of the key (HTTP 401 or 403). They were lost before too, but the statistics did not say so.

### @antireverse/guard

- No change.

### @antireverse/harden

- Scripts that are no modules share the names at their top with the other scripts of the page. Harden keeps those names now, unless it knows that the file is a module: by its `import` or `export`, by the HTML of the bundle, or because another file imports it. Before, the second script did not find them, or did not run at all because both held the decoder under the same name. A file counts as a module only when an address in the bundle leads to it and to no other file, as a browser would read the page: with `<base href>` and import maps, and without the tags in comments, in the text of a script or inside a picture. Any sign that a page loads a file as a classic script keeps its names, whatever the file is called.
- A script that is no module may be written as the language allows it there (`with`, `010`), and a file named `.cjs` may `return` at its top. Before, the run ended with a parse error.
- Some names stand for two things and stay as they are now: the `var` of a `catch` block with the name of what is caught, a parameter that is there twice, a function declared in a block of a script that is not strict, and `__proto__`. A component of JSX keeps a capital letter.
- A string that begins with a byte order mark keeps it, and one that holds half of a surrogate pair stays as it is. Before, both came out changed. The literals that `import` and `export` ask for stay too.
- The strings stay plain, and the report says why, in files that import each other in a circle and in a file that makes a worker out of the text of its own functions. Before, such a file could stop with an error. The same holds for a file that runs in a worklet, also when it registers with `globalThis.registerProcessor(…)`, is added with `audioWorklet?.addModule(…)`, or imports a file that registers whenever it is loaded; for one that exports and imports a file of the site that is not in the bundle, and inside a `with` block. A file that makes a worker out of text is named on the error output, and as `text_workers` with `--json`.
- A file that declares `atob`, `Uint8Array` or `TextDecoder` at its top keeps working: the decoder asks `globalThis` for the browser's own, or the strings of that file stay plain where that cannot help.
- With `--integrity`, a file that the page loads as a module keeps its names to itself, and `this` at its top stays undefined. A file with an `await` at its top or with `import.meta` is refused like one with `import`: before, it was wrapped and its page stopped. That includes `await (x)`, which reads as a call of a function named `await` too: a script that uses that name without declaring it is refused. A `#!` line stays the first line of the file.
- A folder inside the bundle that is left out because of its name (`dist`, `build`, `.next`, `coverage`) is told on the error output, and as `left_out` with `--json`, also when the leak scan stops the run.
- A minified build is accepted. A name of one or two letters stays as the minifier gave it, and the output is written without white space of its own: a minified chunk of 217 KB now grows by 0.2 % with its names and by 12 % with its strings encrypted, where it grew by 59 % and went out unchanged. Tried in a browser with minified builds of Vite, Webpack, Rspack, Rollup, esbuild and Parcel. A file in which Harden finds nothing to change (a small file of messages, as Vite writes it) counts as protected: it can carry the Canaries and the Clone Beacon, the integrity marker lists it, and `--integrity` wraps it.
- Renaming takes the time that the length of a file takes: 20,000 names in under a second, where they took six minutes.
- Five ways of writing a name were renamed wrongly, and the script stopped with `… is not defined` or wrote a global: the head of a `for…of` or `for…in` that writes names declared before it through a pattern (`for ([first] of list)`), a name that one pattern writes twice (`[value, value] = pair`), a closure in a parameter that reads an outer name which the body of the function declares too, and a default in the pattern of a `catch` that names another name of the pattern (`catch ({ a, b = a })`). They are right now; the names of such a `catch` pattern stay as they are.
- A string in backticks is encrypted like one in quotation marks. The minifier of Vite writes every string so, and none of them was encrypted. Where a `${…}` stands in it, each piece of text of three characters or more is encrypted and stays in its place in the same template; a shorter piece stays as it is, and so does a template that a tag reads (`` html`…` ``).
- A file whose encrypted strings would pass the size budget has the longest strings that fit encrypted, and the report says how many stay plain (`strings_plain` with `--json`). Before, such a file kept every string plain: a catalogue of messages, which is nearly all text, hid nothing.
- TypeScript given as source, with the `balanced` profile: a key of a signature (`interface Labels { "first-key": string }`) and the name in `declare module "name"` stay strings, and a file with `import x = require("name")` or `import("name")` as a type is read. Before, the key became a variable of the decoder, the declared module lost its name, and the other two stopped the run. A string in a declaration that only declares (`declare const mode = "production"`, and what stands in `declare module`, `declare global`, a declared namespace or class) stays a string too: the compiler takes a literal there, and Harden could not read its own output again.
- TypeScript given to Harden as source: three things changed what the compiled file does, and are right now. A variable that is only declared (`declare const buildVersion: string`, also in `declare global { … }`) keeps its name; before, the code read a name that nobody sets. `this` written as the first parameter of a function stays `this`; before, it became a real parameter and every argument moved by one. An exported `const` of a `namespace` stays exported; before, `Shop.size` was `undefined`. And the name of a method in an interface or of an abstract method is no longer renamed with a local of the same name, which the compiler refused.
- TypeScript given as source, more: a parameter that is a property (`constructor(public items: number[])`) keeps its name; before, a local of the same name gave the property another name, and `basket.items` was `undefined`. The members of an enum and what a namespace exports keep their names; before, `enum Size { Small = 1, Large = Small * 2 }` beside a `const Small` computed `Large` from the constant. A name that is a type in one place and a value in another stays, and a name in the signature of a function is no longer tied to what the body declares; the compiler refused both.
- TypeScript given as source, the rest: `enum Size { "Small" = 1, Large = Small * 2 }` keeps the name `Small`, and a string in a part of the value of a member stays a string; before, `Large` was computed from another `Small`, and `enum Route { Home = base }` had one key more. `(a?.b)!.c` keeps its parentheses. A file that calls `(eval as any)("…")` or `eval!("…")` keeps its names, as one with `eval("…")` does. An interface that adds to a global one or to another module keeps its name, a name in the signature of a type (`({ size }: Box) => typeof size`) is no longer taken for a variable of the file, and `override` before a parameter that is a property is printed; the compiler refused these three.
- A name that the value of a `switch` reads in a function (`switch (list.some((item) => item === kind))`) and one of its cases declares stays. Before, the script stopped with `Cannot access … before initialization`.
- `f((a &&= 2), ([b] = [3]))` keeps its parentheses, and so does such an assignment in `import(…)`. Without them it is legal too, but Node 22 refuses to read the file, and so may a browser with an engine of that age.
- A rest parameter that is a pattern, `(...[first = outer])`, with a `var outer` in the body of the function ended with `outer is not defined` after Harden. The names in such a parameter stay now.
- A file nested deep is read: a text built from thousands of pieces joined by `+`, a long `else if` chain, hundreds of calls inside calls. Before, the run ended with `parse error: Maximum call stack size exceeded`, in a file that is good JavaScript. Harden now reads such a bundle a second time in a thread with a stack of 64 MB, names the file on the error output, and writes what it would have written. A file too deep for that as well (some 25,000 calls or arrays inside each other, 90,000 pieces joined by `+`) ends the run with exit code 1 and says what to do: split the expression, or leave the file as it is with `--map`. Where a page, or a file that is left as it is, stays unread, the run goes on as before and now says that what it loads is not known. A deep script with `with`, or a deep module that awaits at its top, was reported with a syntax error that it does not have; both are read as what they are.
- A new name is never one that the file already has, as a property or as a global that a loop makes by writing it in its head (`for ([total] of list)`).
- What Harden plants comes before the strings. Where the encrypted strings of a file leave no room for the Canaries, the Clone Beacon or the integrity marker within the size budget, the one file that carries them keeps the longest strings that fit beside them, or none, and the report says so. Which file carries them is as before. Before, such a run ended with exit code 1, for some seeds and not for others, or the marker listed fewer files. The room of the marker is kept whether one is planted or not: the output with a marker is still the output without it and the marker's line. A file that keeps its names because it calls `eval` and gives up strings as well says both.

## 0.3.0

### Upgrading

- **Upgrade soon if one of these is true for you.** Your server runs on Windows and a Rule in enforce protects a path. Or a virtual patch is in enforce. On 0.2.0, Shield can be passed by in both cases; the list of `@antireverse/shield-node` says how.
- Nothing in your code has to change: no function, option or command was removed or renamed.
- The build step may stop where it did not before, and says why. Harden ends with exit code 3 when the leak scan finds something in a file that it could not read until now: a text in UTF-16, or a file named `constructor`. It ends with 1 when no file is left that can hold the Canaries, because an entry of `--map` that was ignored now leaves its file out, or because the Clone Beacon of `--origin`, 79 bytes longer, no longer fits a very small bundle. It ends with 2 when no script is UTF-8.
- You may upgrade the packages or the Airverse API first. These packages were tried with the API as it was when 0.2.0 was published, and the packages of 0.1.0 and 0.2.0 with the API of today. An Incident that rests on what is new in Events needs both.
- Harden your bundle again with this version and register the Build. Only a bundle hardened with it says which page Google Translate shows.
- Shield now tells the API whether a client asked for an object that is new to it, and with `actorKey` a 16-bit tag that names neither the client nor the object. The [guide](https://github.com/imransetiadi/antireverse/blob/main/docs/shield.md#what-shield-sends) lists every field of an Event.

### @antireverse/shield-node

- **Security, Windows only: a Rule on a path could be passed by.** NTFS gives a file more names than its own, such as `private::$INDEX_ALLOCATION`, `secret.txt::$DATA` and `CONFID~1`. `express.static` served the file under them, and Shield did not recognise the path. On Linux and macOS nothing changes. On Windows a Rule on `/v1/things/a` now also matches `/v1/things/a:run`.
- **Security: a virtual patch about a name in the query could be passed by** with a bracket written as `%5D` in the right place, such as `?x=1[__proto__%5D=1`. Shield now reads a field in every way that the common parsers do.
- The virtual patches for lodash and qs recognise the spellings that these libraries read (`a.__proto__.x`, `["__proto__"].x`, paths in a query, a form or a multipart name) and leave alone a comment that only writes about them. This needs the API of this version too: an older Shield goes on with the old conditions.
- A decoy key counts wherever it is tried: as the whole value of any header, cookie, query parameter or body field, and as the user name or password of `Basic`. Before, only `Authorization: Bearer`, `x-api-key` and `api_key` were looked at. Of a body, Shield sees what your body parser read: the first 1,000 values, when the request declares at most 100 KB and is neither compressed nor sent in chunks.
- New in Events: whether an object is new to the client, for the Incidents Enumeration and Scraping, and which copy of a signed request this is, for Replayed request.
- Express 4 is supported and tested, beside Express 5, on Linux and Windows and with Node 22.12, 22, 24 and 26.
- `endpoint` may end in any number of slashes without costing time, and a lockfile that is a pipe is not waited for.

### @antireverse/guard

- No change in what it does. `endpoint` may end in any number of slashes without costing time.

### @antireverse/harden

- The Clone Beacon no longer reports your own page when somebody reads it through Google Translate. The planted statement is 79 bytes longer (64 with gzip).
- `--map`: a path may be written with `\` or `./`. Before, such an entry was ignored without a word and the file was changed although you had asked to leave it alone. An entry that names no file of the bundle is now told on the error output, and as `map_unmatched` with `--json`.
- A script that is not UTF-8 is written byte for byte, and the report names it (`not_utf8`). Before, its letters outside ASCII were lost for good. A bundle in which no script is UTF-8 now ends with exit code 2.
- JSON files with a byte order mark or in UTF-16, as Windows PowerShell writes them, are read: `--map`, `--leak-allow`, `--routes`, `--logic` and `--lockfile`.
- The leak scan reads UTF-16 text that begins with a byte order mark, and a file named `constructor`. A key in either was shipped before.

## 0.2.0

### Upgrading

- Nothing in your code has to change. To let the kill switch reach Guard, give it `configKey`.

### @antireverse/shield-node

- `stats().safeMode` says whether the applied Policy was served in safe mode, by the switch of the App or the operator's for all, and since when.
- An Event of a signed request says whether the type of its body was listed in `bodyVerified`.

### @antireverse/guard

- Guard obeys the kill switch of the App: with `configKey`, the public key of `GET /v1/guard-config-key`, it applies the level that the API signs into each challenge.

### @antireverse/harden

- No change.

## 0.1.0

### @antireverse/shield-node

- First version.

### @antireverse/guard

- First version.

### @antireverse/harden

- First version.
