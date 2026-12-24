# Harden

`antireverse harden` is a build-time step you run in your own CI over a web bundle you own. It makes reverse engineering costlier without changing behaviour, and the source never leaves the machine. Only a Build Manifest (hashes, paths, costs) is uploaded, and only when you pass `--register`.

Responsible use: Harden protects software you own. It is not for evading detection or protecting software you do not own.

## Running it

The `antireverse` command is the `@antireverse/harden` package, which is on npm. Install it as a development dependency of the project whose bundle you protect, at an exact version:

```bash
npm install --save-dev --save-exact @antireverse/harden@0.3.0
npx --no-install antireverse --help
```

It is plain JavaScript, run as `npx --no-install antireverse …`. `--no-install` makes npx run only the copy installed in your project: it never downloads or runs a package named `antireverse` from the registry. Babel 8, which Harden depends on, supports Node 22.18 and newer (not 23, and 24 from 24.11). On Node 22.12 npm warns when it installs Harden and the command was seen to work; with npm's `engine-strict` the install is refused. Shield and Guard need only Node 22.12.

Every command below uses this installed form. `--help` prints the full list of options and exit codes. Harden registers what it built with an Airverse API, which is not on a registry: you run it from the repository ([Getting started](getting-started.md)).

Two alternatives to npm:

- **A tarball you build yourself.** `npm run sdk:pack` in the Airverse repository writes it; then, in your project, `npm install --save-dev --ignore-scripts <path>/antireverse-harden-<version>.tgz`. The commands are the same.
- **A clone of the repository.** Its entry point there is a TypeScript file. On Node 22.23 or newer (tested on 22.23.4) `npx --no-install antireverse …` works inside the clone as written. On Node 22.12 the bin fails at once with `ERR_UNKNOWN_FILE_EXTENSION`: there, write `npx tsx packages/harden/src/cli.ts` in place of `npx --no-install antireverse` in every command (or `node --experimental-strip-types node_modules/.bin/antireverse`, which prints an ExperimentalWarning).

## Harden a bundle

```bash
npx --no-install antireverse harden <bundle-dir> --profile balanced --out <out-dir> --test "node /absolute/path/to/test-bundle.mjs"
```

The commands here are written for a Unix shell. On Windows they are the same but for this:

- `--test` takes the path as Windows writes it, in quotation marks when it holds a space. In `cmd.exe`: `--test "node \"C:\my shop\test-bundle.mjs\""`.
- A command that ends in `\` goes on in the next line. Write it on one line, or end the line with a backtick in PowerShell and with `^` in `cmd.exe`.
- A variable is set with `$env:AR_ADMIN_KEY = "<the admin key>"` in PowerShell and `set AR_ADMIN_KEY=<the admin key>` in `cmd.exe`, there without quotation marks: they would become part of the key.

In order, Harden:

1. **Scans for leaks** before it changes anything: source maps, private keys, known secret-key formats, random-looking values assigned to secret-like names, internal URLs. A finding fails the run with exit 3; nothing is written or registered.
2. **Protects** each file according to the profile.
3. **Plants Canaries**: one decoy API key and two decoy internal routes. Shield watches for them once the Build is registered: the key as the whole value of any header, cookie, query parameter or body field or as the credential in `Authorization`, and the routes. Of a body it sees what a body parser put on `request.body`: the first 1,000 values, when the request declares at most 100 KB and is neither compressed nor sent in chunks.
4. **Proves equivalence**: with `--test`, it runs your test command against the protected copy and fails if anything differs.

| Option | What it does |
|---|---|
| `--profile <p>` | `light` = identifier mangling; `balanced` (default) = mangling + string encryption bound at the use site; `maximum` = `balanced` for now. |
| `--out <dir>` | Writes the protected files. Without it Harden only reports and writes nothing. Use a folder other than `<bundle-dir>`: the same folder is overwritten. |
| `--test <command>` | Runs this command against the protected copy as the equivalence gate. The command runs inside a temporary copy of `<bundle-dir>` that holds the protected files, not in your project root: give a command that tests the files in its current directory (name your test script by absolute path), and do not `cd` back into the project, which would test the unprotected build. |
| `--seed <n>` | An integer seed for reproducible output (with `--register`, apart from the integrity marker's line, see below). |
| `--map <file.json>` | A JSON map of `"relative/path": "skip"` to emit a file unchanged. A path may be written with `\`, as on Windows. An entry that names no file of the bundle is told on the error output (and as `map_unmatched` with `--json`) and stops nothing. |
| `--integrity` | Wraps already-bundled (non-ESM) output in a tamper self-check. Refused, with exit code 1, for a file that only a module can run: one with `import` or `export`, with an `await` at its top, or with `import.meta`. A script that uses the name `await` without declaring it is taken for such a module. |
| `--leak-allow <file>` | The leak allowlist. Default: `.antireverse/leak-allow.json` in the working directory. |
| `--json` | Prints a machine-readable report. |

### After the bundler, before the hashes

Run Harden on what your bundler wrote, and let nothing rewrite the scripts afterwards. It is tried in a browser with the output of Vite, Webpack, Rspack, Rollup, esbuild and Parcel, minified and not, and with scripts written by hand. Leave the minifier of your bundler on: what Harden writes has no white space of its own either, and a minified file comes out about as large as it went in before its strings are encrypted.

- **Names.** A module has its names to itself, and Harden changes all that are not exported. The names at the top of any other script belong to the whole page: another script, or an `onclick` in the HTML, may use them. They stay, and only the names inside functions change. Harden takes a file for a module when it has `import` or `export`, when it is named `.mjs`, or when the bundle says so in a way that a browser would act on: a page loads it with `type="module"` or `modulepreload`, or another file imports it, and that address leads to this file and to no other. `<base href>` (for the tags after it) and the import maps of a page are followed. A tag in a comment, in a `<textarea>`, in the text of a script, in a `<template>` or inside an `<svg>` picture is no sign of a module. An address in another folder of the site, or on another site, counts only when two different files of the bundle are addressed through it; one that only ends like a file of yours (`https://cdn.example/lib/utils.js`) says nothing. An address that a script file gives to `new Worker` may be read from any page of the bundle and from the folder of the script itself, which is where a worker reads it: when it then names two different files, neither counts. The options must say `{ type: "module" }` and nothing that could say otherwise.

  The other way round Harden is generous, because keeping names costs little: a file is no module when any page loads it without `type="module"`, wherever that tag stands, even in a comment; when it is started as a worker without `{ type: "module" }`; or when it calls `importScripts` or its address stands in such a call. The script tags in the page of a frame that is written in an attribute (`srcdoc`) count as well. In a picture the address of a script is its `href`; an address that climbs above the top of the bundle (`../app.js` in a page at the top) also counts for the file at the top, where a browser stays when your bundle is the top of its site. That holds whatever the file is called. So give Harden the folder with the HTML in it. A file named `.cjs`, `.jsx` or of TypeScript that no page loads is input for Node or a compiler: all its names change.
- **Short names.** A name of one or two letters stays as it is. In a minified build those are the minifier's names, which say nothing, so Harden renames next to nothing there: what it adds to such a build is the encryption of its strings (the `balanced` profile) and what it plants. A variable that is exported where it is declared (`export const SKUS = …`) keeps its name inside the file too, as an exported function does. So do the names of a `catch` clause that takes what it catches apart (`catch ({ code, message })`).
- **TypeScript.** A `.ts` file comes out as TypeScript, and a name in a type annotation (`basket: Basket`, `value is string`, `typeof defaults`) follows the name it stands for, so that what passed the compiler before Harden passes it after. That is tested with 297 small files, not proven for all of the language: see the limits below. Some names stay as they are, wherever the file has them:
  - what you only declare, which is the name of something outside the file: `declare const buildVersion: string`, and all that stands in `declare global { … }`, `declare module "name" { … }` or a declared namespace. A class of the file that has the name of such an interface keeps it too;
  - interfaces, types, enums and namespaces, and with them the members of an enum and everything that a namespace exports;
  - a parameter that is a property (`constructor(public items: number[])`);
  - a name that is a type in one place and a value in another (`interface Point` at the top and a `const Point` inside a function; a parameter named `Date`). A class, and a value that has its type beside it (`const Tier = …; type Tier = …`), change their names as other values do.
- **Strings.** A string in backticks is encrypted like one in quotation marks. Where a `${…}` stands in it, each piece of text of three characters or more is encrypted and stays in its place in the same template, and a shorter piece (`": "`) stays as it is. A template that a tag reads (`` html`…` ``) stays plain. In TypeScript given as source, a string stays where the language wants a string: the value of a member of an enum, also in a part of it (`base + "/home"`) and in a constant that it reads, a key of a signature, and the name of a module in `declare module "name"`, `import x = require("name")` and `import("name")` as a type. Strings stay plain in some files, and the report says why for each:
  - files that import each other in a circle, and a file that exports something and imports a file of your site that is not in the bundle or cannot be read (that file may import it back): there a function may run before the strings are decoded;
  - a file that runs in a worklet (audio, paint, layout, animation), where there is nothing to decode with: one that `addModule` loads by an address written there, one that calls `registerProcessor`, `registerPaint`, `registerLayout` or `registerAnimator`, and what they import. Where that call runs whenever the file is loaded, at its top and under no condition, the files that import it count too: no page can load them;
  - a file that makes a worker out of the text of its own functions. Harden names such a file on the error output too (`text_workers` with `--json`): a function that it takes from *another* file for that worker is protected there and will not run in the worker. Leave that other file as it is with `--map`;
  - a file that declares `atob`, `Uint8Array` or `TextDecoder` at its top as a function of a classic script, or together with `globalThis`. Declared in another way, the decoder asks `globalThis` for the browser's own.

  The strings inside a `with` block stay plain as well.
- **Hashes.** A page may name the hash of each script (`integrity="sha384-…"`, an import map, the list of Angular's service worker), and the browser refuses a script that has another. When a file of the bundle holds the hash of a script that Harden changes, the run ends with exit code 1 and names both; nothing is written. Write the hashes after Harden, or leave that script as it is with `--map`. The hash is found however it is written: as `integrity` writes it, also as `sha-384-…` and in capitals, in the alphabet for addresses (`-` and `_`), with any of its signs as an escape of a script or of JSON (`\u002b`, `\x2F`, `\/`, `\53`; the dash of the name too, `sha384\u002D…`, as Django writes it), also escaped twice, with every letter escaped as an obfuscator does, in a string that goes on in the next line, in an address (`%2B`), with character references (`&#43;`, also written twice as in `srcdoc`), and directly after a letter or a digit, as in JSON that writes a quotation mark as `\u0022`. The digest of a header counts as well, where your host reads its headers from a file of the bundle (`Unencoded-Digest: sha-256=:…:` in `_headers`): a browser may refuse a script that has another. A hash in a comment of a page counts too: what a browser takes for a comment cannot be told for certain without building the page as it does, and a stop is cheaper than a page that loads nothing. Take such a comment out, or leave the script as it is with `--map`. A hash that a script puts together while it runs (`"sha384-" + rest`) is not seen. When the hashes stand in a script itself (the runtime chunk that a bundler's integrity plugin writes), they cannot be written after Harden without changing a script that Harden has protected and registered: leave the scripts that are named there as they are with `--map`, or keep the plugin away from the scripts that you give to Harden. A hash that your server adds later, or a `Content-Security-Policy` in its settings, is not in the bundle: Harden does not see it.
- **Folders.** Folders named `node_modules`, `dist`, `build`, `.next`, `coverage` or `.git` *inside* the bundle are left out. When one of them holds scripts (other than `node_modules` and `.git`), Harden says how many (`left_out` with `--json`): run it on that folder itself to protect them.

A script that is not UTF-8 (windows-1252, for example) is emitted byte for byte, and the report names it: Harden cannot know which letters a browser would read in it. The leak scan still reads it. A bundle in which no script is UTF-8 leaves nothing to protect: the run ends with exit code 2. The JSON files you give to Harden may be UTF-8 or, as Windows PowerShell writes them, UTF-16.

A module is never shipped more than 35 % larger (gzip). Where the encrypted strings of a file would exceed that, the longest strings that fit are encrypted and the rest stay plain. The report says so for the file (`string encryption in part: the 37 longest of 400 strings; …`), and `--json` has the number that stay as `strings_plain`. Encrypted text does not pack: a file that is nearly all text, such as a catalogue of messages, has about one string in ten encrypted with this budget. Where not even the longest string fits, the file falls back to mangle-only, and where the names alone exceed the budget it is emitted unchanged, with the reason in the report.

What Harden plants comes before the strings. The one file that carries the Canaries, the Clone Beacon and the integrity marker keeps the longest strings that fit beside them, or none ("the file needed the room for what is planted"), and the other files keep theirs. That file is one that loads when a visitor opens your site, where such a file has the room, and of these the largest. Only then does the beacon run with the visit, and does Guard see the marker. Harden reads which files those are from the `index.html` at the top of the bundle and from the imports. Where there is no such page, or it names no script of the bundle, a file that no other file loads counts, and so does the entry whose chunks import it back; in a Webpack build it is the file with Webpack's runtime, and an entry chunk with the chunks that it needs. After these come the files that load later, then workers and worklets. **If your server writes the pages, look at the file that the report names**: it should be one that every page loads. Builds of Turbopack, of React Router in framework mode and pages with Astro islands do not say in their files which that is, and Harden may take another. The report names the file. The room of the marker is kept in that file whether a marker is planted or not, so that the strings of a build do not depend on it.

To accept a reviewed leak finding, commit its fingerprint with a reason in `.antireverse/leak-allow.json`:

```json
{ "version": 1, "allow": [{ "fingerprint": "<32 hex>", "reason": "Public demo key, revoked" }] }
```

## Register the Build: `--register`

`--register` sends the Manifest to Airverse so the Build appears on the App's **Builds** page, and its Canaries are watched. It needs all five of these flags:

| Flag | Value |
|---|---|
| `--endpoint <url>` | The Airverse API, for example `http://127.0.0.1:8787`. It must not contain credentials. |
| `--key-env <VAR>` | The name of the environment variable that holds the admin key. The key is read only from there and never printed. |
| `--app <appId>` | The App ID, `app_` and 24 hex characters. |
| `--environment <env>` | `production`, `staging` or `development`: the App's Environment, as chosen when the App was created. A Build for another Environment does not complete the App's **Harden your build** set-up step. |
| `--build-version <v>` | The version of the app you are hardening, one line: for example its `package.json` version or its own commit, not a commit of this repository. |

```bash
export AR_ADMIN_KEY="<the admin key>"
```

```bash
npx --no-install antireverse harden dist --out dist-protected \
  --register --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --app <appId> --environment production --build-version 1.4.0
```

More flags that work with `--register`:

- `--lockfile <path>`: the npm lockfile to read (default `./package-lock.json`). Package names and versions are sent with the Build for known-vulnerability Findings.
- `--fail-on <low|medium|high|critical>`: exit 4 when the registered Build has open Findings at or above that level.
- `--origin <origin>`: plants a Clone Beacon. Give each origin your bundle is served from (`https://host[:port]`), up to 20; a copy running anywhere else reports once. Your page as Google Translate shows it (`shop-example-com.translate.goog`) is recognised and opens no Incident, unless the allowed origin has a port or the bundle was hardened with version 0.2.0 or older.
- `--no-integrity-marker`: does not plant the integrity marker (see below).

```bash
npx --no-install antireverse harden dist --out dist-protected \
  --origin https://shop.example.com \
  --register --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --app <appId> --environment production --build-version 1.4.0 \
  --lockfile package-lock.json --fail-on high
```

## Integrity marker

With `--register`, Harden plants one more statement beside the Canaries: the **integrity marker**. It lets Airverse notice when the files a browser received are not the files of the Build you registered.

- **What is planted.** One line, in the same file as the Canaries, that adds `{ b: <Build ID>, f: [<file paths>] }` to a list under `globalThis[Symbol.for("ar.build")]`. It holds identifiers only: the Build ID and up to 32 file paths, the planted file first and then the largest protected files. It never holds a hash, runs inside `try`/`catch`, and does nothing else.
- **What is registered.** The Manifest lists the same paths in the same order (`integrity.files`), and for every file its SHA-256 and size (`artifacts`). The hash is of the exact bytes Harden writes to `--out`.
- **How it is used.** An attestation may carry the hashes a browser observed for these files; the API compares them with the registered Build. [Guard](guard.md#tamper-detection) collects and sends these hashes from pages that run it; a page without Guard reports nothing. A Build is watched from its first fully matching report; after that, a file whose hash differs opens a High **Tampered Build** Incident that names the Build, the file and both hashes. A file that belongs to another recent Build of the same App Environment (a deploy in progress, a cache) is not counted. Recent means one of the newest 20 Builds of that App Environment, or a Build registered in the last 30 days. The report never changes the attestation, the verdict or what Shield does.
- **It never fails a build.** Strings that fill the budget of the file give their room to the marker first. If the marker still does not fit the size budget, Harden plants it with fewer files, or not at all. The report says so (`! Integrity marker: …`), `--json` has `integrity_marker` with the files and how many were left out, and the Manifest lists only the files that were planted. That happens where every file that loads with a page is small.
- **Reproducible output.** The marker names the Build ID, which is new on every run. Two runs with the same `--seed` are byte-identical apart from that one line, and identical altogether with `--no-integrity-marker`. Where the size budget has no room for every file in the list, a Build ID that compresses worse can leave one file fewer in it.

> **Serve the files exactly as Harden wrote them.** The registered hashes are of the bytes in `--out`. A step that rewrites those files afterwards changes their hashes: a minifier or bundler run after Harden, a build step that appends a source-map comment or a banner, a server or CDN feature that injects or rewrites code (analytics snippets, "auto-minify", HTML or script rewriting, email obfuscation), a line-ending or encoding conversion in the deploy (CRLF, a byte order mark). Run Harden as the last step that touches the files. If a later step must change them, such a Build is never seen matching, so it is never watched and opens no Incident; turn the marker off with `--no-integrity-marker` to make that explicit.

The marker is not the `--integrity` option: `--integrity` wraps a script in a self-check inside the bundle; the integrity marker only names the Build so that the comparison happens on the server.

> **With `--integrity`, the Build is not watched.** `--integrity` puts the whole planted file, marker included, into a string inside its self-check wrapper. Guard finds a Build by the marker's text in the bytes it is served, and inside that string the text is escaped, so Guard does not find it and sends no report. The Build is registered as usual and its page works; it just never becomes watched and never opens a Tampered Build Incident. Harden says so: the report shows `! Integrity marker: with --integrity this Build is not watched for tampering (the self-check wrapper hides the marker from Guard)`, and `--json` has `"watched": false` in `integrity_marker`. Use one or the other for a Build: `--integrity` for a self-check inside the bundle, or the marker (without `--integrity`) for tamper detection by Guard.

## Reverse Assessment: `--routes`, `--logic`, `--assess`

These flags feed the [Reverse Assessment](reverse-assessment.md), which attacks the protected output and scores how well it resists.

- `--routes <file>`: your route inventory, a JSON array of `"METHOD /path"` with `:param` segments, at most 2,000. Objective Map is judged against it. It is sent beside the Manifest, never written to `--out`, and never shown to the assessing agent.

  ```json
  ["GET /api/products/:id", "POST /api/login", "GET /api/admin/reports"]
  ```

- `--logic <file>`: up to 5 protected functions with hidden test vectors, for Objective Logic. Each function has an `id`, a `description`, up to 2 public `examples` and 10 to 200 hidden `vectors` (`{ "input": [args], "output": value }`); the file is at most 1 MB. The agent sees the id, description and examples, never the vectors.

  ```json
  {
    "functions": [
      {
        "id": "price-with-tax",
        "description": "The price in cents including tax: price in cents and tax rate in percent, rounded to a cent.",
        "examples": [{ "input": [1000, 10], "output": 1100 }],
        "vectors": [{ "input": [0, 10], "output": 0 }, { "input": [999, 7], "output": 1069 }]
      }
    ]
  }
  ```

  (A real file needs at least 10 vectors per function.)

- `--assess <T1|T2|T3>`: after registration, uploads the protected output (at most 25 MB and 1,000 files) and queues an Assessment at that tier. It prints the Assessment id and a Console link. Needs `--register`.

```bash
npx --no-install antireverse harden dist --out dist-protected --integrity \
  --register --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --app <appId> --environment production --build-version 1.4.0 \
  --routes routes.json --logic logic.json --assess T1
```

Without `--logic`, Logic is not assessed and the run is inconclusive. Without `--integrity`, the Build has no tamper check, so a small edit is enough for the attacker to achieve Tamper.

`--wait` and `--on-no-score` (below) need `--min-rrs`, and `--min-rrs` needs `--assess`.

## CI gate on the score

### In the same step: `--min-rrs`

Add `--min-rrs <0-100>` to a `harden --register --assess <tier>` run. Harden writes `--out` first, then waits for the Assessment and fails the step when the score is lower than your threshold.

```bash
npx --no-install antireverse harden dist --out dist-protected \
  --register --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --app <appId> --environment production --build-version 1.4.0 \
  --routes routes.json --logic logic.json --assess T1 --min-rrs 60
```

- `--wait <s>`: how long to wait, 1 to 86,400 seconds. Default: the tier's time plus 300 seconds. Progress goes to stderr every minute.
- `--on-no-score <fail|pass>`: what to do when there is no score (inconclusive, failed, or the wait ran out). `fail` (default) exits 6; `pass` passes with a warning and reports the gate as skipped.

### In a later step: `antireverse gate`

When the Assessment was queued by an earlier step, gate on it by its id:

```bash
npx --no-install antireverse gate --assessment <asm_id> --min-rrs 60 \
  --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY
```

```bash
npx --no-install antireverse gate --assessment <asm_id> --min-rrs 60 \
  --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --wait 1200 --on-no-score pass --json
```

`gate` takes `--assessment`, `--min-rrs`, `--endpoint` and `--key-env` (all required), and `--wait`, `--on-no-score` and `--json`. Any other argument is a usage error.

Both forms print the score, the threshold, the status and the two weakest Objectives. With `--json` the report has a `gate` (in `antireverse gate`) or `rrs_gate` (in `harden`) object with `result`: `passed`, `failed`, `no_score` or `skipped`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Failure: a parse error, a file nested too deep to read, a hash of a script that Harden changes, an equivalence failure, a budget even mangle-only cannot meet, a registration error, or a gate that could not be evaluated |
| 2 | Usage or input error, checked before any work |
| 3 | The leak scan found something; nothing was written or registered |
| 4 | Open Findings at or above `--fail-on` |
| 5 | The score is below `--min-rrs` |
| 6 | No score: inconclusive, failed, or the wait ran out (unless `--on-no-score pass`) |

When 4 and 5 or 6 both apply, 4 wins and both gates are reported.

## Honest limits

- Mangling and string encryption are obfuscation, not secrecy: the decoder ships in the bundle. Never put real secrets in client code.
- `--integrity` is a tamper signal for already-bundled code, not tamper-proofing.
- **In a minified build the names stay the minifier's.** With the `light` profile Harden adds only what it plants to such a build; the report shows `0 names`. The strings are what it protects there (`balanced`).
- A template that a tag reads (`` html`…` ``, `` gql`…` ``) stays plain, with all its text. In a template with a `${…}` in it, a piece of text of fewer than three characters stays plain.
- A file whose strings do not all fit the size budget has the longest encrypted, not the most important: Harden does not know which text matters to you. How many fit is found in a few tries and ends when most of the room is used: a few more may have fitted. The budget is the same for every file and is not set on the command line.
- TypeScript given as source: `.tsx`, decorators and `accessor` fields were not tried (an `accessor` field is not read at all, nor is a member of an enum in brackets, `["Small"] = 1`: the run ends with a parse error). A type that is written outside a type annotation, in the signature of a function, and names something that the body of that function declares again (`<T extends typeof config>` with a `var config` in the body) may be tied to the wrong one: the compiler then refuses the output. Nothing of this changes what a compiled file does.
- A TypeScript file with its strings encrypted (`balanced`) runs as before but does not pass a strict type check: the decoder that Harden adds is plain JavaScript, and a string that a type depended on (`"light" as const`) is a variable now. Compile first and give Harden the JavaScript, or use the `light` profile for TypeScript. Two things do not run as before. A `const enum` that is read in brackets (`Route["home-page"]`) stops with `Route is not defined`: the key is a variable now, and the compiler no longer writes the value in its place. And an enum with a member that reads a string of another file (`import { base } from "./base.ts"; enum Route { Home = base }`) has one key more, from the value back to the name.
- A file whose expressions are nested deep (more than some 1,300 strings joined by `+`, as a compiled template may have, or 400 calls inside each other) is more than the first thread of Node reads. Harden then reads the bundle a second time in a thread with a stack of 64 MB and says so on the error output, with the name of the file. That takes longer: about a second for 4,000 pieces joined by `+`, and for 16,000 between 2 and 12 seconds, more where the pieces differ. A file deeper than that thread reads (some 25,000 calls or arrays inside each other, 90,000 pieces joined by `+`) ends the run with exit code 1 and names the file and the two ways out: split the expression, or leave the file as it is with `--map`. A file that is left as it is, and a script written inside a page, are read only for which files they load. Where one is too deep for that thread as well, or the system gives no such thread, the run goes on and a line says that this is not known: a file loaded from there as a classic script, in a worker or in a worklet may not work after Harden. Leave such a file as it is with `--map` too, and check the output with `--test`.
- What a program reads of its own names changes: `constructor.name`, `fn.name` and the text of a function are not what they were, as after a minifier.
- With `--integrity`, `let`, `const` and `class` at the top of a script are no longer seen by the other scripts of the page. In a script that begins with `"use strict"`, and in a file that Harden knows as a module, neither are `var` and functions.
- HTML inside a picture (`<foreignObject>`, the `<title>` of an `<svg>`) is read by the rules of the picture. A module that is loaded only from there keeps the names at its top, which is safe.
- A hash is not found when one of its letters is written by a name for a character (`&fjlig;` for `fj`), when it is percent-escaped twice (`%252B`), or when the name of the algorithm is broken over two lines of a string.
- Reading stays quick for any page that a tool or a person writes. Two things cost a product and take seconds only in the thousands: the folders of the pages times the addresses that one script gives to workers, and the import maps of one page times its imports.
- Whether two scripts of a page give the same name to different things is not looked at across files: a script that declares `atob` as a function at its top changes it for every other script of the page, and Harden keeps plain only the strings of the file that declares it.
- A name that an import map resolves is followed when the map is in a page of the bundle. A map that your server writes is not seen: a bare name (`import "controllers/app"`) then counts as a package that does not import your files back. Which importer a scope of an import map is for is not weighed: every table of the map counts.
- What a script does to a page while it runs is not seen: an address that it gives to `<base>`, an import map that it adds or writes with `document.write`. Nor is an import map in the page of a frame (`srcdoc`). Two files that only such a map ties to each other in a circle may stop: leave one of them as it is with `--map`.
- A worklet's file is not seen when `addModule` gets an address that is put together while the script runs, and the file registers under another name (`const add = registerProcessor`), or imports one that registers in any other way than with a plain call at its top: in a function, under a condition or inside braces, as part of a longer expression (`void registerProcessor(…)`, `export const done = registerProcessor(…)`), or in TypeScript beside a `declare const registerProcessor`. Write the address where `addModule` is called, or leave the file as it is with `--map`.
- An address that `importScripts` gets from a variable (`const url = "lib.js"; importScripts(url)`) is not seen. That matters only for a file that a page also loads as a module: write the address in the call, or leave that file as it is with `--map`.
- A file that calls a function of its own named `registerProcessor`, `registerPaint`, `registerLayout` or `registerAnimator` is taken for a worklet's: its strings stay plain, and those of the files it imports. The report names each.
- Given the source of an app and not what the bundler wrote, Harden takes a file that imports the address of a worklet (`import url from "./gain.ts?worker&url"`, also `?url` and `?raw`) for one that imports the worklet: its strings stay plain, and the report says that it runs in a worklet. Nothing stops. Run Harden after the bundler.
- A file that calls `eval` or uses `with` is left unmangled. Public export names, imports and property keys are preserved by design.
- The leak scan matches patterns; multi-line or computed secrets and symlinked files are not caught, nor is what stands in UTF-16 text without a byte order mark.
- Canaries are only seen where Shield runs. A cloner who edits the bundle can remove the Clone Beacon.
- The integrity marker catches tampering that does not adapt to it. Someone who changes the files can also remove the marker, remove Guard, or report the registered hashes. An origin that was changed before it ever served the registered files is never seen matching, so it is never watched. A page of an older Build that is neither among the newest 20 Builds of its App Environment nor registered in the last 30 days, and is still served somewhere (a long-lived cache, a forgotten host), is reported as tampered when it loads a file of a newer Build: register Builds for what you serve, and take old deployments down. Anyone who knows the public App ID can report a false mismatch for a watched Build, and can also use up the limits so that real reports of the same hour are not recorded. The limits are per Build: 20 new file-and-hash pairs an hour and 50 in any 24 hours, one Detection per file and hash per hour, and 600 reports an hour that carry a mismatch. When a limit hid something, the Incident says so ("More distinct hashes were reported than are recorded."). Guard hashes only files the page loads from its own origin; see [Guard](guard.md#tamper-detection) for what it sends and its limits.

See also: [Reverse Assessment](reverse-assessment.md), [Getting started](getting-started.md).
