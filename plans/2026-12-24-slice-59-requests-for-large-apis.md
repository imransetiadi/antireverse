# Slice 59: enough requests for an API of a hundred endpoints

Ticket: `tickets/59-requests-for-large-apis.md`. Decisions D-454 to D-459.

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-scan.ts` | The budgets: 800 requests, 2,400 seconds, 16 MB, 300 requests for the plain round; the same with test accounts |
| `packages/protocol/src/campaign.ts` | 840 rows of the log |
| `apps/api/migrations/0081_campaign_log_rows.sql` | The same number in the two checks of the database |
| `apps/api/src/campaign/scan-host.ts`, `runner.ts` | One profile of the gate in place of two; the tests that found no room, counted |
| `apps/api/src/campaign/scan-accounts.ts` | The order and the shares of the signed part (after the review) |
| `packages/protocol/src/prove.ts`, `apps/api/src/campaign/gate.ts` | When the signed window closes, as time that is left (after the review) |
| `apps/console/src/features/campaigns/` | The last 100 rows while a Campaign runs; the sentences about budgets |

Order of the work: measure what an API needs; the tests with their new numbers, seen failing; limits and migration; the Console; documents, independent review, Jev, pull request.
