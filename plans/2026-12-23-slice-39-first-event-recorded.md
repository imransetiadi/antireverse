# Plan, slice 39: the first Event of an Environment is recorded

Ticket: `tickets/39-first-event-recorded.md`.

| File | Holds |
|---|---|
| `apps/api/test/setup.test.ts` | The record: with the batch, once, the earliest, for each Environment, none when rolled back, none for another tenant; the migration over old Events |
| `apps/api/migrations/0073_setup_first_event.sql` | `setup_first_event`, the record for old Events |
| `apps/api/src/stores/usage.ts` | The call, in the statement that counts the batch |
| `apps/api/src/stores/setup.ts` | Shield's step by the record |

**What must hold:** the page shows the times that it showed; the request role still cannot write the record by itself; storing a batch costs no further round trip.
