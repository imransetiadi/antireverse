# 64. An API does not run on the database of a newer version without being told

**Status:** in progress, 2026-12-24. Decisions D-520 and D-521.

## What is wrong

The API migrates its database when it starts, and a migration is never undone. The way back after an upgrade is a restore of the backup made before it, and then the earlier version (OPERATION.md §3.1). Whoever forgets the restore gets no word: the migration step skips the names it does not know, and the older code serves and writes on a schema it was not written for.

How bad that is was measured before anything was built. The API's own tests of two releases ran on today's schema:

| Release | Migrations it does not know | Tests | Failed |
|---|---|---|---|
| 0.3.0 | 7 | 2,780 | 12 |
| 0.2.0 | 18 | 2,436 | 30 |

No request, sign-in, limit, Policy or Incident failed. With 0.3.0 every failure is about a table that it does not know: its export of an Organization leaves that table out, and its retention does not sweep it. With 0.2.0 it is that, and tests that read the schema itself (how row-level security is declared since 0068, an index that moved). So an operator in trouble can go back without a restore and lose nothing; and a customer who asks for their data meanwhile gets an incomplete copy, and nobody knows. The next migration may be of another kind: nothing holds it to this.

## What changes

- **The API refuses to start** on a database that holds migrations it does not know. One line says which is the newest, which is the newest that this version has, and both ways on. Nothing has been written by then: the check comes before the first migration.
- **`AR_ACCEPT_NEWER_DATABASE=<name of that newest migration>`** starts it all the same. The value has to be exactly that name, so the setting does not hold for a later version. The API then warns at each start what the older code leaves out.
- The same for the local data directory (PGlite) and a PostgreSQL server, and for `vulns:sync`.
- **The way back is rehearsed on the running package in CI**: an upgrade by one migration, the earlier image refused, started with the setting (nothing written since is lost), and after the restore started without it.

## What stays

An upgrade is as before. A database that is not newer never looks at the setting.

## Honest limits

- **Only versions from this one on refuse.** Going back to an earlier one is as silent as before.
- **An older API that is running while a newer one migrates is not stopped.** With several API containers, the old ones serve on the new schema until they are replaced; one that restarts in between refuses.
- **That older code works on a newer schema is measured for two releases, once.** No test holds the next migration to it.
- A container that refuses is restarted by Docker again and again, and says its line each time.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-520 | The slice: this one, over finding slow API probing 0.25 | `older_api_newer_database` 0.66, confidence 0.62 |
| D-521 | Refuse, with a setting that names the exact migration | `refuse_naming_the_version` 0.88, confidence 0.86 |

## Independent review

To be filled in.
