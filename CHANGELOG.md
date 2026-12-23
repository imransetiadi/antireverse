# What changed in Shield, Guard and Harden

`@antireverse/shield-node`, `@antireverse/guard` and `@antireverse/harden` share one version number and are published together. Install the three at the same version. A minor version adds and corrects; what your code calls changes only with a major version. When a version was published, and from which commit, stands on its npm page.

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
