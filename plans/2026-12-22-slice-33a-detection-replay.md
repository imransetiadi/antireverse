# Plan, slice 33a: detection replay

Ticket: `tickets/33-detection-replay.md`.

| File | Holds |
|---|---|
| `tests/e2e/replay/corpus.ts` | Packs, attack variants, benign personas. Pure: a seed gives the same sessions every time |
| `tests/e2e/replay/shop.ts` | The target: an Express shop behind Shield |
| `tests/e2e/replay/world.ts` | API, two Apps (with Rules, and as installed), Shields, the shared clock, sending, reading Incidents |
| `tests/e2e/replay/judge.ts` | Outcomes to counts, and what the command prints. Pure |
| `tests/e2e/replay/cli.ts` | The run: prints one `GATE-RESULT` line; `--write-baseline D-<number>` |
| `tests/e2e/detection-replay.test.ts` | Corpus and judge, and that every pack of SDD §11 has a set |
| `tests/e2e/detection-replay.http.test.ts` | A small replay: one attack that must be found, one that must not be, benign sessions, and a mutated run |
| `tools/gate/src/detection.ts` | What the counts mean: rates, targets, comparison with the baseline. Used by the command and by the gate, which judges the counts itself |
| `tools/gate` | Checks `detection-targets` and `detection-regression`, criteria `qa16-detection` and `gate-detection-regression` |

**Two Apps.** `shop` has what the documentation tells a customer to switch on: login protection, a block on the admin area, signed orders. `plain` has Shield installed and no Rule: most customers' first day. Attacks on logins run against both.

**The clock.** Every session has times of its own. The replay merges the benign sessions into one timeline and sends them in order; before a request it sets the clock. Shield's buffered Events are sent whenever ten seconds have passed on that clock, so the Detector sees them about as late as in production. Attack sessions run one after another, two hours apart, and every Incident is resolved before the next, so that none is counted for the wrong attack.

**Order.** Unit tests of the judge and the corpus (red), code, the small replay (red with the Detector's threshold mutated), the whole run, the baseline, the gate, CI, documents.
