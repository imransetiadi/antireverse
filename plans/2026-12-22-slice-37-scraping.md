# Plan, slice 37: a client that copies the catalogue

Ticket: `tickets/37-scraping.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/incidents.ts`, `events.ts` | The rule in the table, what it counts; the tag of an object |
| `packages/shield-node/src/objects.ts`, `express.ts` | The tag, from the hash that Shield makes anyway |
| `apps/api/migrations/0071_scraping.sql` | The rule in the checks of `incidents` and `detections`; the column `given_route` and its index |
| `apps/api/src/stores/events.ts` | Writes `given_route` with an Event |
| `apps/api/src/detect/windows.ts` | Bounds by what windows hold, and who gives way |
| `apps/api/src/detect/reading.ts` | The counters in memory (an hour in steps of five minutes) and the question to the database |
| `apps/api/src/detect/crawlers.ts`, `apps/api/scripts/crawlers.ts` | The published networks, and the script that renews them |
| `apps/api/src/detect/rules.ts`, `detector.ts` | What counts, and one call for it |
| `apps/api/src/stores/incidents.ts` | The Detection's route, the Incident's evidence |
| `apps/console/…/incident-detail.tsx`, `messages/en.ts` | The text of a Detection and what to do |
| `tests/e2e/replay/*` | Version 7: visitors before a scraper, known readers, a map, a film that some watch and most leave, a screen on a wall |

**Order.** Protocol and migration, counters, question, Detector, evidence, Console, replay and baseline, cost on PostgreSQL 16, documents, review. Each with its test first.

**What must hold:** no read of the database for a client below 300; one shared read for all clients of a route within ten minutes, and nobody holds a connection while waiting for it; the counters have bounds of their own and do not push out the windows of other rules; an error of a question is logged without data and loses nothing but that answer.
