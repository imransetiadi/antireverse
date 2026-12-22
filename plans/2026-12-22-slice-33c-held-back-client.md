# Plan, slice 33c: a client that a login protection holds back

Ticket: `tickets/33c-held-back-client.md`.

| File | Holds |
|---|---|
| `apps/api/src/detect/rules.ts` | `heldBack`: a throttle of a login protection whose login was refused; `failed-signin-burst` counts it, in the predicate and in SQL (there without the client's first in the window) |
| `apps/api/src/detect/detector.ts` | Leaves out a client's first throttle, which counts toward `credential-stuffing`; keeps that rule's window after it was reached, with the time, and counts no throttle for 10 minutes, or longer while two clients go on |
| `apps/api/src/stores/incidents.ts` | The scope of a login Incident's evidence: where a client's first throttle is looked for, and when a wave was on |
| `packages/protocol/src/incidents.ts` | The comment of the public rule table |
| `apps/api/test/held-back-client.test.ts` | The rule against the API with a clock |
| `tools/gate/baselines/detection-replay.json` | New baseline, D-285 |

**Which is a client's first throttle** the Detector reads from the `credential-stuffing` window of the same network, which already holds the key of each client it counted (`onceKey`: actor hash and fixed window of 5 minutes). The evidence uses `firstOfClient`, which asks the same of the stored Events in one pass over the network's span; a question for each Event is quadratic.

**Order.** Tests (red), rules, Detector, the older tests that say "a single client opens nothing", replay and baseline, documents.
