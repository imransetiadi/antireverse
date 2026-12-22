# Plan: slice 26i, the Console works for a Member

Source: independent review of 26a to 26h (2026-12-22), findings 1 to 3. Ticket 26, acceptance of 26i. Decisions D-267, D-268.

1. API, test first: `GET /v1/organization` opens to the role `member` (gate, one line); the routes below it stay closed. `app-grants.test.ts`, `app-admin-keys.test.ts`.
2. API, test first: `GET /v1/rules-of-engagement/current` for a principal held to some Apps: scope filtered by `listTargets({ appIds })`, contacts emptied, `partial: true`. Protocol `CurrentRulesOfEngagementSchema`. `campaign-app-scope.test.ts`.
3. Console, test first: `app` in the values a refusal returns, `defaultValue` of `AppSelect`, and the form's `key`; the key form gets a `key`, which also keeps its expiry. `app-select-kept.test.tsx` runs the real components with the real actions.
4. Console: Security in a Member's bar; the new Campaign page names an Owner or Admin in place of a link to the closed Rules page.
5. Browser journey as a Member (`member-console.e2e.ts`): invited, every link of the bar, a refused form, a verified host, a launched Campaign, removed.

Not in this slice: the review's API findings (26j).
