# Plan: slice 26j, App access checked where it counts

Source: independent review of 26a to 26h (2026-12-22), findings 4 to 8 and one of its suspicions. Ticket 26, acceptance of 26j. Decision D-270.

1. Failing tests first: `apps/api/test/app-access-recheck.test.ts` (seven, all seen failing), and the runner's own entries in `campaign-runner.test.ts`.
2. `alert-channels.ts`: the App check becomes one function, asked before the lookup and again under the Organization lock. `prove.ts`: adding a target checks in the writing transaction; verifying asks again before it records. `campaigns.ts`: stopping asks again before it writes. `app-grants.ts`: a revoked App key holds no grant.
3. `target-unavailable` in the protocol, the API's text and the Console's text.
4. `appId` in every audit entry about a row that belongs to an App: allowlist, alert channels, targets, Campaigns (routes and runner), admin keys.
5. `claim` refuses a key made for one App.

6. After the independent review (D-271): `requireKey` keeps its decision as a function (`stillAllowed`); `limitBody` and the two lookup routes ask it again. A body limit on `POST /v1/campaigns` and the operator routes.

Known and kept: see the handoff in MEMORY.md §12 and SECURITY.md, "As built (slice 26j)".
