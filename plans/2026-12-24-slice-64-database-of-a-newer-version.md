# Slice 64: the database of a newer version

Ticket: `tickets/64-database-of-a-newer-version.md`. Decisions D-520 and D-521.

| File | What it does |
|---|---|
| `apps/api/src/db/migrate.ts` | The check, before the first pending migration |
| `apps/api/src/db/{db,server}.ts` | Hand the setting and the warning through for both databases |
| `apps/api/src/config.ts`, `server.ts`, `vulns/cli.ts` | `AR_ACCEPT_NEWER_DATABASE` |
| `deploy/{compose.yml,env.example}` | The setting in the package |
| `.github/scripts/package-going-back.sh`, `ci.yml` | The way back, rehearsed on the running package |
| `OPERATION.md` §3.1, `README.md` | The way back without a restore, and what it leaves out |

Order: tests of `migrate` and `openDb` first, then the start of the API, then the package with real containers, then documents, an independent review, Jev, the pull request.
