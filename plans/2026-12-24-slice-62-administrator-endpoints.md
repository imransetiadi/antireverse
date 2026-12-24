# Slice 62: endpoints for administrators

Ticket: `tickets/62-administrator-endpoints.md`. Decisions D-500 to D-509.

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-scan.ts` | The words, which address and which text names administrators, the class SC-22, the sentence of the report |
| `packages/protocol/src/api-description.ts` | Reads the tags and the scopes of an operation |
| `packages/protocol/src/campaign.ts` | An endpoint may say that it is for administrators; the coverage may say that A is one |
| `apps/api/migrations/0083_campaign_administrators.sql` | The class in the database, word for word |
| `apps/api/src/campaign/body-facts.ts` | Whether a profile names an administrator's role |
| `apps/api/src/campaign/scan-administrators.ts` | The judgement and the addresses to guess |
| `apps/api/src/campaign/scan-host.ts`, `scan-accounts.ts` | When they run; ten known ones and a guess behind a sign-in are asked for as A; the places that are kept in the report |
| `apps/range/src/api.ts` | Four weaknesses and their traps |

Order of the work: tests against models, seen failing; protocol and migration; the scanner; the reference API; a comparison with the version before on many sizes of API; documents, independent review, Jev, pull request.
