# Plan: slice 28h, an ordinary database user

1. Reproduce on a throwaway PostgreSQL 16: three failures (ticket).
2. Decide how the owner reads its own tables (D-276): Jev first picked a policy for the owner (`owner_policy` 0.67 over `no_force` 0.27, confidence 0.60). Designing it showed two facts Jev did not have: a policy that names a user is part of a dump, so a backup no longer restores under another name; and one that names nobody is joined by OR to the tenant condition, which loses the index. Asked again with them: `no_force` 0.88 (confidence 0.86).
3. Tests first: `server-plain-user.test.ts` (fresh-server cases behind `AR_TEST_FRESH_SERVER`, since a role belongs to the whole server); `test/plain-user.ts` gives the server runs of all API tests a database owned by an ordinary user.
4. Migration 0068: `NO FORCE` on every table that forces. `src/db/request-role.ts`: make the role, check it, take it on, before the migrations. The same statement in the restore command.
5. CI: a first step on the fresh service container; the route tests on the ordinary user.
