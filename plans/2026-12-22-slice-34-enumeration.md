# Plan, slice 34: a client that asks for one object after another

Ticket: `tickets/34-enumeration.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/events.ts` | `request.new_object`, optional: absent for an older Shield, a route without a parameter and an unknown client |
| `packages/shield-node/src/objects.ts` | The table of recent objects |
| `packages/shield-node/src/express.ts` | Asks it when the response closes, if the app gave the answer |
| `packages/protocol/src/incidents.ts` | The rule in the public table; `route` on its Detections |
| `apps/api/migrations/0070_enumeration.sql` | The rule in the checks |
| `apps/api/src/detect/rules.ts` | What a refused new object is, as a predicate and in SQL |
| `apps/api/src/detect/walk.ts` | The questions to the database |
| `apps/api/src/detect/windows.ts` | The Detector's windows in memory and their bounds, once for the walks and once for all other rules |
| `apps/api/src/detect/detector.ts` | Counts per client and route; the burst that is a walk |
| `apps/api/src/stores/incidents.ts` | The evidence |
| `apps/console` | The route of a Detection |
| `tests/e2e/replay/` | Corpus version 4 |

**The table in Shield.** 65,536 places in groups of four, 8 bytes each: half a megabyte, made at the first request that needs it. A place holds 32 bits of a hash and the second of last use. The hash is SHA-256 with a secret of the process over client, method, address and status. In a full group the oldest gives way, so a repeat that is fast enough to matter (30 in five minutes) stays: it would take thousands of new objects a second to push it out. The client is the one the actor hash stands for: an IPv4 address or an IPv6 /64.

The status is part of what is remembered: otherwise a client asks for each object once in a way that is answered with 400, and the refusal that follows is not new. A client that goes away before the answer gets no mark: Node would record 200, and that would count as served.

**Memory in the Detector.** A window per client and route, with the newest 100 refusals. They have bounds of their own (1,000 for an Organization, 10,000 in all): every missing page opens one, and they must not push out those of other rules. A network that holds more than a tenth of its Organization's bound gives way first. After a look at the database the window asks nothing for 10 seconds, then for 20, 40 and 60, and counts on meanwhile.

**The queries.** The client's own objects come through the index on the actor hash, the newest 20,000 Events at most. The others come from the newest 50,000 Events of the App within an hour, all routes at once, and one read serves everybody for ten seconds. Networks are compared, not requests.

**A burst that is a walk.** When "Failed sign-in burst" is reached and at least half of what it counted are new objects of one client on one route, the same questions are asked first, in a transaction of their own. If it is a walk, that part is recorded as Enumeration, unless an open Incident got a Detection of the network and route in the last five minutes. The rest goes on counting. If it is no walk, or the question fails, the burst is recorded as before.

**Order.** Shield's table and mark (red first), protocol, migration, rule and queries against the API with a clock, Detector, evidence, Console, corpus version 4, baseline, documents, review.
