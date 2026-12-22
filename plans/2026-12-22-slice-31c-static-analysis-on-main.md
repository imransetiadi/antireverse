# Plan, slice 31c: static analysis on main

Ticket: `tickets/31c-static-analysis-on-main.md`.

| File | Holds |
|---|---|
| `.github/workflows/scans.yml` | The variable of the job "Static analysis", with the reason |
| `tools/gate/baselines/scan-accepted.json` | The two findings that are there on purpose |
| `tools/gate/test/scan-runs.test.ts` | The variable is set, and the entry that proves it is in the list |
| `packages/protocol/src/urls.ts` | `withoutTrailingSlashes`, `withoutQuery` |
| `packages/protocol/src/prove.ts` | The end of a path segment, without an expression |
| `packages/shield-node/src/transport.ts` | `serviceUrl`: Shield has no dependency, so it has its own |
| `packages/guard/src/guard.js` | The same for Guard |
| `apps/api/src/notify/ssrf.ts` | The dotted end of an IPv6 address is what follows the last colon |

**Order.** The workflow, its test and the two entries first, pushed alone: the pull request must turn red with the other 15 findings. Then the tests of the functions (red on a long text), the functions, the callers, the documents.
