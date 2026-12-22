# Slice 30d: backup and restore of the packaged deployment

Ticket: [30d](../tickets/30d-package-backup.md). Decisions: MEMORY.md D-281, D-282.

1. **Command** (`apps/api/src/backup/server-backup.ts`, `server-cli.ts`), tests first in `server-backup.test.ts`: `--into`, `--keep`, a complete or no folder, refusal without the signing key, known key names only.
2. **Restore as one transaction.** `pg_restore --file=-` writes SQL into `psql`; the input begins with `BEGIN` and the drops, and gets its `COMMIT` only after `pg_restore` ended with 0. Tests: the ways to fail above, and `upgrade-server.test.ts` for the way back from an upgrade, first seen failing.
3. **Image** (`deploy/Dockerfile`, target `backup`): `postgres:16-trixie` for its client tools, Node and the source from the runtime stage, user 1000.
4. **Compose**: services `backup` (`/data` read-only) and `restore` under the profile `backup`; `AR_BACKUP_DIR` for a folder on the host.
5. **Proof in CI** (`.github/scripts/package-backup.sh`, job "Deployment images"); the image in "Image scan".
6. **Documents**: OPERATION.md §3.1 and §10, `deploy/env.example`, MEMORY.md.
7. Independent review, then the findings test-first.
