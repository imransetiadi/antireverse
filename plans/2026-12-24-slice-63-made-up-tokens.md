# Slice 63: tokens that anyone can write

Ticket: `tickets/63-made-up-tokens.md`. Decisions D-510 to D-517.

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-accounts.ts` | The four new uses of a credential, as the log names them |
| `packages/protocol/src/campaign-scan.ts`, `campaign.ts` | The classes SC-23 and SC-24 |
| `apps/api/migrations/0084_campaign_tokens.sql` | The uses and the classes in the database, word for word |
| `apps/api/src/campaign/known-secrets.ts` | The well-known secrets, and which of them signed a token |
| `apps/api/src/campaign/made-tokens.ts` | The tokens that Airverse writes |
| `apps/api/src/campaign/credentials.ts` | Gives them by their use, and masks them |
| `apps/api/src/campaign/scan-accounts.ts` | Tries them after every other test, on one endpoint that refused the changed copy |
| `apps/api/src/campaign/scan-host.ts` | Leaves requests and a place in the report for them |
| `apps/range/src/api.ts` | Two weaknesses |

Order of the work: tests of the tokens and against models, seen failing; protocol and migration; the tokens; the scanner; the reference API; a comparison with the version before on many sizes of API; documents, independent review, Jev, pull request.
