# Slice 65: the list of known vulnerabilities reaches an installation

Ticket: [65](../tickets/65-advisories-reach-an-installation.md). Test first in every step.

1. **Reader** (`vulns/zip.ts`, `vulns/source.ts`): `ZipBytes` (a buffer or an open file, read by position), ZIP64 end records and extra fields, `inflatedBytesMax`; a file over `entryBytesMax` or over the ratio is yielded without data. Tests: forged ZIP64 archives, each marker with and without its extra field, a real `zip -fz` archive, an archive of 70,000 files.
2. **Download** (`vulns/download.ts`): to an open file whose name is gone at once; a stall ends it, not a total of ten minutes.
3. **Import** (`vulns/sync.ts`, migration 0085 `advisory_imports`): one transaction, batches of 500, one import at a time, the row that says it finished; malware rated critical in the API, not in the protocol package.
4. **Command** (`vulns/cli.ts`): `AR_DATABASE_URL`; `--daily`; no comparing any more.
5. **Comparing** (`exposure/rematch-job.ts`, `exposure/match.ts`): claim with a lease; Findings and Incidents in one transaction; one Organization's failure does not stop the others; the daily line in the log.
6. **Told** (`GET /v1/findings` gains `advisories.compared_at`; Console): fresh, old, never; the empty state only with a fresh list.
7. **Hosting**: Compose service, OPERATION.md, README, `package-advisories.sh` on the running package in CI.
8. **Every night**: `.github/workflows/advisories.yml` with the real archive on a PostgreSQL server.
9. Measured on the real archive: time, memory, size of the tables. Independent review, Jev review and gate.
