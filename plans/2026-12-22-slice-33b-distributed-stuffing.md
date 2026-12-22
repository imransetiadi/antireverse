# Plan, slice 33b: credential stuffing spread over many networks

Ticket: `tickets/33b-distributed-stuffing.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/incidents.ts` | The rule in the public table; `route` on Incidents and Detections, `networks` on Detections (additive, null for every other rule) |
| `apps/api/migrations/0069_distributed_stuffing.sql` | The columns, the rule in the checks, the route in the one-active-Incident index |
| `apps/api/src/detect/rules.ts` | What a refused sign-in is, as a predicate and as the same condition in SQL |
| `apps/api/src/detect/wave.ts` | The one query: this span, and the usual ones; the verdict |
| `apps/api/src/detect/detector.ts` | Counts distinct networks per route; asks for the verdict in the transaction that records the Detection |
| `apps/api/src/stores/incidents.ts` | Grouping by route; the evidence |
| `apps/console` | Route instead of network, what to do, no containment |
| `tests/e2e/replay/` | Corpus version 2: a flash sale, sessions that all end at once, devices with an old password, an attack among real sign-ins |

**In memory** the Detector keeps at most 100 networks per route, in the window it already has for every rule: an Event counts once per network. The bounds per Organization and in all hold as they are.

**The query** runs when the hundredth network arrives. It reads the last one to five minutes of the App (as long as it took to see 100 networks, at least one minute, because Shield sends its Events in batches) and the same span at seven earlier times, through the index on App and time of receipt, and compares networks. Then the route is quiet for one minute, whatever the answer was. So a large customer costs one query of at most eight short spans a minute.

**While an Incident goes on.** Spans that a Detection of the same route covers are left out of the usual level, whatever became of its Incident. Otherwise an attack of several days would become usual: its Incident would stop at "last seen three hours ago", and after a resolve nothing would open again.

**Order.** Tests of the rule against the API with a clock (red), protocol, migration, Detector, store, Console, corpus version 2, baseline, documents.
