# Slice 47: a page that a bundler made still works after Harden

Ticket: `tickets/47-bundled-pages.md`.

1. Try by hand first: one shop through Vite, Webpack, Rollup, esbuild; Harden on the output; both pages in Chromium. Sort what goes wrong into what breaks a page (this slice), size and speed (48) and where the planted lines go (49).
2. Tests first (`packages/harden/test/scripts.test.ts`): the scripts of a page run one after the other in one context of `node:vm`, which shares names as a browser does. Then `cli-files.test.ts` for the hash and the folders.
3. `scripts.ts` (how a file is loaded, circles), then `mangle.ts`, `strings.ts`, `engine.ts`, `babel.ts`; `hashes.ts` and `cli.ts`.
4. Compare odd but legal scripts before and after, and real libraries, in both ways of loading; each difference gets a test.
5. `tools/sdk/compat/bundled.mjs` with the packed tarball; the same script with the tarball of 0.3.0 must fail. A job in `compatibility.yml`.
6. Version 0.3.1, `CHANGELOG.md`, `docs/harden.md`, QASUITE.md §12, OPERATION.md §5.3, the gate's catalog, MEMORY.md.
7. Independent review, corrections, Jev on the diff, PR.
