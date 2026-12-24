# 64. An API does not run on the database of a newer version without being told

**Status:** built and reviewed, 2026-12-24. Decisions D-520 and D-521.

## What is wrong

The API migrates its database when it starts, and a migration is never undone. The way back after an upgrade is a restore of the backup made before it, and then the earlier version (OPERATION.md §3.1). Whoever forgets the restore gets no word: the migration step skips the names it does not know, and the older code serves and writes on a schema it was not written for.

How bad that is was measured before anything was built. The API's own tests of two releases ran on today's schema:

| Release | Migrations it does not know | Tests | Failed |
|---|---|---|---|
| 0.3.0 | 7 | 2,780 | 12 |
| 0.2.0 | 18 | 2,436 | 30 |

No request, sign-in, limit, Policy or Incident failed. With 0.3.0 every failure is about a table that it does not know: its export of an Organization leaves that table out, and its retention does not sweep it. With 0.2.0 it is that, and tests that read the schema itself (how row-level security is declared since 0068, an index that moved). These tests read what the older code wrote. What the newer version had written was tried by the independent review with real releases: the API answers, and the Console of 0.2.0 does not open its list of Incidents when one is of a newer Rule, nor does 0.3.0 open the report of a Campaign with a Finding of a newer class. So an operator in trouble can go back without a restore and keep all data, with pages that fail; and a customer who asks for their data meanwhile gets an incomplete copy, and nobody knows. The next migration may be of another kind: nothing holds it to this.

## What changes

- **The API refuses to start** on a database that holds migrations it does not know. One line says which is the newest of them, which is the newest that this version has, and both ways on. When the database is not ahead but of another branch, the line says that instead. Nothing has been written by then: the check comes before the first migration.
- **`AR_ACCEPT_NEWER_DATABASE=<name of that newest migration>`** starts it all the same. The value has to be exactly that name, so the setting does not hold for a later version. The API then warns at each start what the older code leaves out.
- The same for the local data directory (PGlite) and a PostgreSQL server, and for `vulns:sync`.
- **The way back is rehearsed on the running package in CI**: an upgrade by one migration, the earlier image refused, started with the setting (nothing written since is lost), and after the restore started without it.

## What stays

An upgrade is as before, unless the database holds a migration that the newer version does not have (a hotfix of a branch). A database without such a migration never looks at the setting.

## Honest limits

- **Only versions from this one on refuse.** Going back to an earlier one is as silent as before.
- **An older API that is running while a newer one migrates is not stopped.** With several API containers, the old ones serve on the new schema until they are replaced; one that restarts in between refuses.
- **That older code works on a newer schema is measured for two releases, once.** No test holds the next migration to it.
- **An export by the older code writes new columns of known tables as they are** (`SELECT *`). A secret in such a column would not be hashed. No migration so far added one. OPERATION.md says not to hand out exports made in that time; an export that fails closed on unknown columns would be a slice of its own.
- `docker compose up -d` ends with 0 while the API is refused and restarted. Only the log, or `--wait`, tells.
- A container that refuses is restarted by Docker again and again, and says its line each time.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-520 | The slice: this one, over finding slow API probing 0.25 | `older_api_newer_database` 0.66, confidence 0.62 |
| D-521 | Refuse, with a setting that names the exact migration | `refuse_naming_the_version` 0.88, confidence 0.86 |

## Independent review

One reviewer read commit b31ce11 and reproduced each finding: none high, three medium, two low. All are corrected.

| | Finding | Now |
|---|---|---|
| M1 | "Lose nothing" was measured on rows that the older code wrote. With an Incident of a newer Rule the Console of 0.2.0 loses its whole Incidents page, with a Finding of a newer class both releases lose the report | Said in the warning, in OPERATION.md §3.1 and above |
| M2 | "Left out of exports" is true of tables, not of columns: a new column is exported, a secret among them in clear | The same places; exports made in that time are not to be handed out |
| M3 | No test held the check to come before the first migration, and the script on the package accepted any name | A test with a missing migration and an unknown one; the script tries another name |
| L1 | A database of another branch was called "newer", and the advice was wrong | A line of its own; the README says how to keep branches apart |
| L2 | README and OPERATION.md §5 contradicted the change | Corrected |

What held: the script on the package, and OPERATION.md followed word for word; starts of several versions at once on a PostgreSQL server; the refusal leaves no key file and no lock; `vulns:sync`; the deletion of an Organization finds unknown tables. Not tried: a Campaign queued by the newer version and picked up by the older one; the older Console in a browser.

**Jev on the result:** `jev_gate` *escalate* for low confidence (composite 0.74, safe to apply 0.45), four of five claims verified (0.98, 0.96, 0.85, 0.73) and none contradicted; the fifth, about the documents, had no document in its evidence, and with their text it was verified (0.98). `jev_review` *escalate* (0.68): its lowest score is for how far the change reaches (every start of the API), which is what the slice is.
