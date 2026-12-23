# Plan, slice 38: reads of Events that an index bounds

Ticket: `tickets/38-indexed-reads.md`.

| File | Holds |
|---|---|
| `apps/api/test/event-reads.test.ts` | What requests and the Detector ask of `events` for Incidents, walks, data subjects, patches and safe mode, explained as they send it |
| `apps/api/migrations/0072_event_actor_columns.sql` | Two generated columns, two indexes for three, `subject_erase` over the column |
| `apps/api/src/stores/incidents.ts` | Evidence, Actors and Policy versions by the columns; the evidence about a route, newest first |
| `apps/api/src/stores/safe-mode.ts` | The last Event received, no further back than it matters |
| `apps/api/src/detect/walk.ts` | A client's own Events by its hash |
| `apps/api/src/routes/data-controls.ts` | A data subject by its hash |

**Order.** The test first, seen failing on the old schema; the migration; the conditions; the same on PostgreSQL 16; measured before and after; documents; review.

**What must hold:** row-level security as it was; the same evidence, Actors and counts as before; an Event from before the migration is found; nothing of an Event is stored that was not stored before.
