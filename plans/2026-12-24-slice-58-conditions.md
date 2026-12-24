# Slice 58: database injection without an error text

Ticket: `tickets/58-conditions.md`. Decisions D-446 to D-453.

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-scan.ts` | The conditions as fixed text (`scanConditions`), the class SC-18 |
| `packages/protocol/src/api-description.ts` | The example of a parameter that may be left out (D-450) |
| `apps/api/migrations/0080_campaign_conditions.sql` | The table of classes once more, with SC-18 |
| `apps/api/src/campaign/conditions.ts` | Pure: the order of the conditions; whether an answer is the plain one, and whether the answers follow |
| `apps/api/src/campaign/scan-host.ts` | The test of one value; its place: after everything else (D-452; planned after the quotes, which the review showed to cost older Findings) |
| `apps/range/src/api.ts` | Weaknesses A30 to A32 and their traps |

Order of the work: protocol and class; the pure part; the run against PostgreSQL in the process; the reference API and end to end; documents, independent review, Jev, pull request.
