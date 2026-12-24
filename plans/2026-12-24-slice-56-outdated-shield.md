# Slice 56: the Console says when an App runs an outdated Shield

Ticket: `tickets/56-outdated-shield.md`. Decisions D-420 to D-430.

## Parts

| File | What it does |
|---|---|
| `packages/protocol/src/shield-versions.ts` | The versions in the answer of the set-up route, their limits, which `sdk` of a batch counts, and `runningVersions`: which of the versions run now. Pure |
| `apps/api/migrations/0078_shield_versions.sql` | The table `shield_versions` and `shield_version_seen`, which the ingest calls |
| `apps/api/src/stores/shield-versions.ts` | The read |
| `apps/api/src/stores/{events,usage}.ts`, `routes/ingest.ts` | The version goes with the batch into the query that meters it: no further round trip |
| `apps/api/src/routes/apps.ts` | `GET /v1/apps/:appId/setup` answers `shield_versions` too |
| `apps/api/src/data/{export,retention}.ts` | The table is exported and classified |
| `apps/console/src/lib/released-version.ts` | `SHIELD_SECURITY_RELEASES` beside `RELEASED_VERSION` |
| `apps/console/src/features/setup/load.ts` | `loadAppHints`: the set-up progress and the versions from one request that never breaks a page |
| `apps/console/src/features/shield-version/judge.ts`, `{notice,versions}.tsx` | The verdict per version, the warning, the list |
| The pages of an App, `app/apps/page.tsx` | Where it stands |

## Order

1. Protocol, tests first.
2. Migration, ingest and read, tests first; then the plain PostgreSQL server.
3. Console: verdict, list checked by the change log, notice, pages.
4. The whole in a browser, by hand: an API, a Console, batches of two versions.
5. Documents, independent review, Jev, pull request.
