# Slice 66: "Credential not checked" behind a short cache

Ticket: `tickets/66-credential-behind-a-cache.md`. Decisions D-540 to D-543.

| File | What it does |
|---|---|
| `apps/api/src/campaign/scan-accounts.ts` | `proveChanged` asks three times, each after a stranger who was refused, and goes on beside a cache; `askRightAfterA` finds the cache |
| `apps/api/src/campaign/scan-host.ts` | `undecided`: a check of which nothing is known, whatever another endpoint said |
| `apps/api/test/campaign-changed-scan.test.ts` | The sequence, missing answers, the end of the Campaign, data that changes, caches |

Order: the false Finding measured in a model, Jev, tests seen failing, the code, the comparison with the version before, documents, an independent review, the pull request.
