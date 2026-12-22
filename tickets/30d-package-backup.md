# 30d. Backup and restore of the packaged deployment

**Status:** built 2026-12-22. D-281, D-282.

**Goal:** whoever runs the package (`deploy/compose.yml`) can back up the database and the key files with one command, by hand or every night, and get both back: after a loss, and after an upgrade that has to be undone.

**Found on the way**

1. The documented command could not run in the package: the API image holds neither npm nor `pg_dump`.
2. **A restore over an upgraded database failed and destroyed it.** `data:restore-server --force` used `pg_restore --clean`, step by step. OPERATION.md names a restore as the way back from an upgrade, and exactly there it stopped: a newer table hangs on an older one, so the older one cannot be dropped. By then 33 of 73 tables and all 43 row-level security policies were gone. Reproduced at three earlier versions of the schema.
3. A key directory given wrongly made a backup without keys, and the command said "done".
4. `deploy/.env` was copied into the images: `.dockerignore` named `.env*` for the root folder only. Whoever got an image got the database password.

**Decisions (Jev)**

- A third image target and two compose services that `up` never starts: `ops_image` 0.99 (confidence 0.99), over a database client in the API's image, a second implementation in shell, and documentation only.
- Old backups go only when the operator asks (`--keep <days>`), and only after the new one is complete: `keep_option_off_by_default` 0.94 (0.93).
- A restore is one transaction of PostgreSQL that first drops what the database held: `one_transaction` 0.69 (0.64), over a second schema, a second database, and `--clean --single-transaction`.

**What holds now**

- [x] `docker compose … run --rm backup --keep 35` writes a folder named by the time (UTC) with the dump, the key files and a manifest. `run --rm restore --from /backups/<name> [--force]` brings both back.
- [x] The backup reads `/data` read-only. The API's image still holds no database client. The new image is scanned like the others.
- [x] A backup that fails leaves nothing. One that was killed leaves a folder called `….partial-…`, never one that looks complete.
- [x] A restore that fails or is killed before its COMMIT leaves the data and the keys as they were: tested with a dump that breaks off, a statement the server refuses, a `pg_restore` that fails at its very end, a key directory that cannot be written, a kill in the middle and one at the last statement. At the COMMIT and after it, the command says that the database may hold the backup already; the same restore once more settles it.
- [x] A backup of an earlier version goes back over the upgraded database: every row, function, trigger, policy, index, constraint and right is as it was, and the upgrade works again afterwards.
- [x] `--force` replaces only a database whose first migration is Airverse's, only its schema `public`, and not while the API is seen connected. An administrator's extension, other schema or default rights stay as they are.
- [x] `--keep` removes only complete backups of the same installation (the same signing key) with this command's own names, says which, and never the newest three.
- [x] CI starts the package, backs it up, deletes both volumes, restores, and finds the same Organization, admin key and signing key; then it loses only the keys, lets the API make new ones, and restores over them.
- [x] No settings file is in an image (checked in CI).

**Independent review:** 4 high, 6 medium and 5 low findings, all fixed, the code ones with a test that failed first.

- High: when `psql` stopped at an SQL error, the command mostly ended without a reason or hung; `--force` took any database with a table `schema_migrations` for ours, as Rails names it too; no backup was possible from a dump of 2 GiB on; a kill while the last index was built could commit the data without the keys.
- Medium: an error after the COMMIT read as "nothing changed"; a large object in the dump ended the transaction early; views, sequences and types were not dropped; an administrator's extension made the restore of an ordinary user fail; `--keep` could remove another installation's only backup; the documented way back from an upgrade migrated the restored database forward again.
- Low: a wrong clock left one backup; a clean-up that failed read as a failed backup; copies of keys left by a killed command were not named; the CI script could pass for another reason; documents.

**Not here:** encryption of a backup, a copy on another machine, point-in-time recovery, a scheduler (cron on the host is the operator's). A backup holds private keys and customer data in clear.
