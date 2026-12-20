# 28 — PostgreSQL server backend

**Status:** 28a built 2026-12-20 (pool backend, per-transaction role, migrate under an advisory lock, `AR_DATABASE_URL`; tested on a local Postgres 16 with `AR_TEST_DATABASE_URL`, skipped without it). 28b (CI job "Tests (PostgreSQL server)" on a postgres:16 service) built; it runs only db-server.test.ts: the wider db, authorization and privacy tests still run on PGlite only, and moving them to the server is open. 28c built: `data:backup-server` / `data:restore-server` (pg_dump custom format plus the key files, manifest with SHA-256, restore into an empty database or with --force; URL only from the environment, split into PG* variables); the upgrade check on a server (`upgrade-server.test.ts`: five earlier versions walked with their seeds, then started at the head) and the OPERATION.md text (§10) are built. Then (2026-12-20): the whole API route suite runs on the server (`AR_TEST_ALL_ON_SERVER=1`, CI job "Tests (PostgreSQL server)"). It found a real difference: concurrent Campaign creation answered 500 (two transactions passed the check, the unique index refused one). Fix (Jev `org_advisory_lock`, 0.98): on a server every transaction scoped to an Organization takes an advisory lock on it, so one Organization runs one transaction at a time, as under PGlite, and different Organizations run in parallel. Three tests that claim a queued Assessment by hand race the app's own runner on a server and are skipped there. Open: the tests that open their own database (not through `makeTestApi`) still run on PGlite only. Owner (Imran, 2026-12-20): "untuk penyimpanan pakai postgresql". Decision by Jev: `driver_pg`, confidence 0.99 (a node-postgres pool beside PGlite, chosen by one URL; not a replacement of PGlite in tests, not PGlite over a socket).

**Today:** `openDb` embeds PGlite (a data directory, one process owner, a pid lock). Request code sees only `Db.tx(scope, fn)` and `owner(fn)`; migrations are plain SQL files applied as the owner; the request role `ar_app` is set once per session with `SET ROLE`.

**Design**
- `AR_DATABASE_URL` set: `openDb` connects a `pg.Pool` to that server instead of opening PGlite. Unset: nothing changes (development and almost all tests stay on PGlite).
- Tenant isolation must hold on a pooled connection: no session-level `SET ROLE`. Each transaction runs `SET LOCAL ROLE ar_app` plus `set_config('app.tenant_id', …, true)`; `owner(fn)` runs without the role switch. A connection returns to the pool with neither set.
- `migrate` takes a small `exec/query/transaction` interface that PGlite and a pool client both satisfy; migrations run as the URL's user (the owner), once, under a Postgres advisory lock so two API instances do not race.
- The role `ar_app` is created by the first migration today; on a managed server the migration user may lack `CREATE ROLE`: the migration then expects the role to exist (documented in OPERATION.md).
- Not in the pid lock: a server needs none; the in-process "one transaction at a time" lock stays for PGlite only.

**Slices**
- 28a: the interface, the pool backend, per-transaction role, migrate over both; tests of the two against a Postgres 16 started locally (`AR_TEST_DATABASE_URL`).
- 28b: CI job with a Postgres service container running the db, tenant isolation, authorization and privacy tests against it; the gate names it.
- 28c: operations: backup and restore of a server database (`pg_dump`/`pg_restore` wrapped by the existing CLI, secret files beside it), the upgrade check on the server, connection settings (TLS, pool size, timeouts), OPERATION.md.

**Requirements:** tenant-isolation tests pass against the real server; every existing PGlite test runs unchanged; one URL points production at a managed PostgreSQL.
