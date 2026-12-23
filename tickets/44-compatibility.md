# 44. Shield and Harden are tried where customers run them

**Status:** built 2026-12-23, D-300 to D-302.

**Goal:** the SDK packages work on the systems, Node lines and Express versions that customers have. QASUITE.md §12 promises a compatibility matrix and nothing ran one: every test ran on Linux with Node 22 and Express 5.3.

**What it found.** One way past Shield and five defects of Harden, each seen first and held by a test that failed before:

| Defect | Where | Correction |
|---|---|---|
| **An enforced Rule on a path was passed by on a Windows server.** NTFS gives a file more names than its own: `/files/private::$INDEX_ALLOCATION/secret.txt` and `secret.txt::$DATA` serve the file, and so does `/files/CONFID~1/secret.txt` on a drive that keeps short names. Shield compared the segments with the Rule as text. nginx had the same defect on Windows (CVE-2010-2263, CVE-2011-4963). | Shield, Windows only; seen with `express.static` on a Windows runner | On Windows each reading of a path is also read with its segments cut at the colon, and a segment written like a short name matches the names it can stand for. On other systems nothing changes: there `/v1/things/a:run` is another path than `/v1/things/a` |
| `"assets\\app.js": "skip"` in the `--map` file was ignored without a word: the file was mangled although its owner had asked to leave it alone. The same for `./assets/app.js`, a typing error, and a name that changed. | Harden, on every system; a Windows path is how one gets there | A backslash and `./` are read as they are meant; an entry that names no file is told at once, also when the run then fails, and in `--json` (`map_unmatched`) |
| `"skip"` changed a file that is not UTF-8: every such letter became `U+FFFD` for good. The same without `"skip"`. | Harden | Such a script is emitted byte for byte, registered with the hash of those bytes, and named in the report (`not_utf8`). The leak scan reads it as before, also with a NUL in it. A bundle with no other script ends with exit 2 |
| JSON files as Windows PowerShell writes them (UTF-8 with a byte order mark, or UTF-16) were refused as "not JSON": `--map`, `--leak-allow`, `--routes`, `--logic`, `--lockfile`. | Harden | Both are read |
| A text file in UTF-16 with a byte order mark was "binary, not scanned" for the leak scan: a key in it was shipped. | Harden | It is scanned |
| A file named `constructor` was never scanned for leaks: every object has a property of that name. | Harden; found by the review, older than this slice | It is scanned |

`npm run sdk:pack` did not work on Windows at all: git made CRLF of the guides, and npm is a shell script there. `.gitattributes` now keeps `LF`, and npm is started through Node. Compared once, on this day: three of the four tarballs made on Windows had the bytes of those made on Linux, and Harden's differed only in the mark that `dist/cli.js` is a program, which npm sets at install.

**What was built**

1. `tools/sdk/compat/installed.mjs`: what a customer does. It installs the packed tarballs with npm in an empty project whose folder has a space in its name, types the documented commands into the system's own shell (`cmd.exe` on Windows, and PowerShell once), and starts a server with Shield in it. A stub of the API receives what the packages send: paths with `/`, hashes of the bytes that were written, route templates, blocked requests, the inventory. No dependency; it runs on every Node we accept.
2. `.github/workflows/compatibility.yml`: that script on Linux and Windows with Node 22.12.0, 22, 24 and 26, and with Express 4; the packages' own tests on the other Node lines, on Windows and with Express 4; the packages packed on Windows and used there. Every night, and on a pull request that touches the SDK packages or what they are built from.
3. `tools/sdk/compat/node-lines.json` is the list of Node lines; the night run compares it with Node's own schedule and says what to change (`tools/sdk/src/node-lines.ts`).
4. The packages' tests run on Windows and with Express 4. A test that depends on the system says what it expects on each; none is skipped.

**Decisions (Jev)**

- The slice: `compat_matrix` 0.36 (confidence 0.28), over preparing the SDK release (0.32), a chaos subset (0.16), a rule for probing (0.08) and a scan of the configuration (0.05). No requirement contradicted.
- First part: `windows_first` 0.44 (0.36), over runtimes and Windows together (0.27) and bundlers first (0.25). Once the packages were installed on Windows, the Node lines and Express 4 cost a line each in the same workflow, so they are in it.
- The Node lines: `static_list_checked_at_night` 0.94 (0.93).
- When it runs: `night_and_sdk_changes` 0.91 (0.89).
- Names on NTFS: `windows_only_readings` 0.69 (0.65), over investigating more (0.11) and the colon alone (0.09).
- A script that is not UTF-8: `copy_bytes` 0.93 (0.92).
- An entry of the map that names nothing: `warn` 0.72 (0.67), over failing when none matches (0.20).
- On the diff: gate *escalate* for low confidence (composite 0.68 for Shield, 0.72 for Harden), the five claims verified (0.61 to 0.94), none contradicted; review *review* (0.76).

**The review** (an agent of its own, on Linux) found no serious defect, and nine smaller ones, each reproduced here and corrected with a test: a script in windows-1252 with a NUL in it was no longer scanned for leaks, a mistake of this slice; the map's stale entry was told only when the run succeeded; single-byte text that begins with the letters of a byte order mark was read as UTF-16; short names matched more than NTFS makes; two test projects were missing in the workflow, and nothing made sure that the Express 4 job had Express 4. It compared 400,000 paths with the version before: on Linux and macOS a Rule matches what it matched.

**Honest limits**

- Bundlers are not tried yet: Harden and Guard with what Vite, Webpack, Rollup, esbuild and Next.js make. Nor browsers other than Chromium, nor macOS.
- A virtual patch that names a path compares it as it is written and once decoded, as the protocol says; not with a backslash as a separator, nor with the other names of NTFS. A Rule does.
- On a Windows server a Rule on `/v1/things/a` also matches `/v1/things/a:run`, which the application may treat as another path.
- UTF-16 text without a byte order mark looks like UTF-8 with NULs: a key in it is not found, and the report does not say so.
- A short name can be set by hand (`fsutil file setshortname`) to anything. Shield knows the names that Windows makes.
- A hard link, a junction or a mounted folder gives a file another path of its own: that is a path of the application, and needs a Rule of its own.
- Customers get the corrections with the next release of the packages.
