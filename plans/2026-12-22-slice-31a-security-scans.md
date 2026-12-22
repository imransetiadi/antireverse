# Plan: slice 31a, security scans in CI

1. Look first: gitleaks 8.30.1 over the history: 74 matches, each read by hand: all made-up keys, ids or test certificates.
2. Ask Jev (D-278): which scanners, how accepted findings are kept, what fails for images, how the release gate learns the result, when a stale entry fails, which CodeQL suite.
3. Tests first (`tools/gate/test/scans.test.ts`, `scan-cli.test.ts`, `scan-runs.test.ts`), then `tools/gate/src/scans.ts` (the judge of the three reports), `scan-cli.ts` (what CI calls, on plain Node), `scan-runs.ts` and `scan-status.ts` (what the gate reads from GitHub).
4. `.github/workflows/scans.yml`: three jobs with a read-only token, the scanners pinned.
5. First run on a draft pull request, since no scanner but gitleaks runs in a development session. Read every finding: fix the real ones test-first, accept the others with their reason.
6. The gate's catalog, QASUITE.md, SECURITY.md, OPERATION.md §5.1, README.md, CONTRIBUTING.md.
7. Independent review (D-279): fix test-first; the secret scan gets a self-test with planted keys. Then `jev_gate` and `jev_review`, merge when every check is green.
