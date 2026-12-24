# Slice 55: test accounts

Ticket: `tickets/55-test-accounts.md`. Decisions D-388 to D-394.

## Parts

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-accounts.ts` | The accounts of a launch: names, which headers, which values; the limits with accounts |
| `packages/protocol/src/prove.ts`, `prove-crypto.ts` | `accounts` in the Rules of Engagement, signed when `allowed` |
| `packages/protocol/src/campaign.ts`, `campaign-scan.ts` | The launch, the Campaign, the log, the evidence and the coverage; three classes; the texts |
| `apps/api/migrations/0077_campaign_accounts.sql` | The columns, the classes, 320 log rows |
| `apps/api/src/campaign/credentials.ts` | Holds the values: the header for an account, a changed copy, masking what comes back |
| `apps/api/src/campaign/gate.ts` | Adds the header of the account a judge names; masks before anything reads the answer |
| `apps/api/src/campaign/body-facts.ts` | Which records a list shows and whether it is the whole list; the identifier of a record |
| `apps/api/src/campaign/findings-scan.ts` | The verifiers of the three classes |
| `apps/api/src/campaign/scan-host.ts` | The signed-in round, the comparison with B, the tests as A, the coverage |
| `apps/api/src/campaign/runner.ts`, `routes/campaigns.ts`, `routes/prove.ts`, stores | From the launch to the gate; dropped at every end |
| `apps/console/src/features/prove/*`, `features/campaigns/*` | The box of the Rules; the accounts in the form; the log, Findings and coverage |
| `apps/range/src/api.ts` | Two users, weaknesses and traps behind the sign-in |

## Order of a Campaign with accounts

1. As before: the front page, the list, the API description, one plain request for each endpoint. An API description that asks for a sign-in is read as A.
2. What asked for a sign-in is requested as A. New endpoints and real identifiers get a plain request first, then one as A.
3. The records of A are asked for as B, after B's own list or profile was read.
4. The changed credential.
5. Private files, pages for operators, the tests: open endpoints without an account, the others as A.

## Order of the work

1. Protocol, tests first.
2. Migration, stores, routes.
3. Credentials and the gate.
4. Facts, verifiers, the run, against the reference API.
5. Runner and an end-to-end test that searches the whole database for the credentials.
6. Console.
7. Documents, independent review, Jev, pull request.
