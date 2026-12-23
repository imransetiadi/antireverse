# Plan, slice 40: accounts made in bulk

Ticket: `tickets/40-fake-accounts.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/incidents.ts` | The rule in the table, `FAKE_ACCOUNT_NETWORKS`, what it counts |
| `apps/api/migrations/0074_fake_accounts.sql` | The rule in the checks of `incidents` and `detections`; the index `events_sign_ups` |
| `apps/api/src/detect/rules.ts` | Which Event made an account, in JavaScript and in SQL |
| `apps/api/src/detect/sign-ups.ts` | The questions: accounts by network, what is usual, networks that asked for nothing else |
| `apps/api/src/detect/sign-up-times.ts` | When to ask, and a clock for it |
| `apps/api/src/detect/detector.ts`, `record.ts` | Several Detections in one transaction |
| `apps/api/src/stores/incidents.ts` | The severity of one kind, the evidence |
| `apps/console/…/incident-detail.tsx`, `messages/en.ts` | The texts |
| `tests/e2e/replay/*` | Version 8: attacks at published rates, a class, newcomers of a sale and of an advertisement, an import |

**Order.** Protocol and migration, which Event counts, the questions, Detector, evidence, Console, replay and baseline, cost on PostgreSQL 16, documents, review. Each with its test first.

**What must hold:** a question is small on an ordinary App, and there is one a minute at most for a route on which accounts go on being made; one at a time for an Organization; the question and what it records are one transaction, so that two processes do not tell the same accounts twice; accounts that a Detection told of are not counted for the next; every read of accounts goes through the index as the request role, on PostgreSQL 16.16 too; the index says the same as the JavaScript, for every route.
