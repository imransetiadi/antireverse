# Slice 44: Shield and Harden are tried where customers run them

Ticket: `tickets/44-compatibility.md`.

1. Try by hand first: the packages' tests on Node 22.12, 24 and 26, with Express 4, and on a Windows runner. Sort what fails into defects and tests that expect one system.
2. `tools/sdk/compat/installed.mjs`: the packed tarballs, used as the guides say, on the system it runs on.
3. On Windows: ask `express.static` which spellings of a path serve a file, and compare with what a Rule blocks.
4. Each defect: a test that fails, then the correction. Shield: `policy/match.ts`. Harden: `text.ts`, `cli.ts`.
5. `compatibility.yml`: one job packs, the others use the tarballs. The list of Node lines in a file, checked at night.
6. The guides (Express 4 and 5, commands on Windows, names on NTFS), QASUITE.md §12, OPERATION.md §5.3, the gate's catalog, MEMORY.md.
7. Independent review, corrections, Jev on the diff, PR.
