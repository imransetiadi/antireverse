# Plan, slice 36: a decoy key is recognised wherever it is tried

Ticket: `tickets/36-canary-everywhere.md`.

| File | Holds |
|---|---|
| `packages/shield-node/src/canary.ts` | `canarySignals` over all headers, cookies and query parameters; `bodyCanarySignals` over a parsed body |
| `packages/shield-node/src/express.ts` | The body's signals join the Event when the response closes |
| `packages/shield-node/src/shield.ts` | Passes both |
| `packages/shield-node/test/canary.test.ts` | Every place, what does not count, what must not run |
| `tests/e2e/replay/corpus.ts`, `world.ts` | Version 6: five more places, sessions that quote the bundle |

**Order.** Headers, cookies and query (red first), the body, the corpus, the baseline, the overhead measurement, documents, review.

**What must hold:** the response is the same byte for byte; the value never leaves the process; a request without Canaries in the Policy costs nothing new.
