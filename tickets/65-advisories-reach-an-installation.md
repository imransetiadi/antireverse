# 65. The list of known vulnerabilities reaches an installation

**Status:** in progress, 2026-12-24. Decisions D-530 to D-536.

## What is wrong

Exposure (slice 19) compares the packages of an App with a local copy of the OSV advisories. That copy has never held the real advisories:

- **`vulns:sync` fails for everybody.** The archive of 2026-12-24 is 226 MB with 234,846 files. The reader refuses it four times over: larger than 200 MB, more than 100,000 files, a ZIP64 archive (every archive with more than 65,535 files is one), and one file over 1 MiB. Only fixtures were ever imported. The limits were below the real size on the day they were written: 191,306 of today's records are of 2025.
- **On a PostgreSQL server it opens the wrong database.** It never reads `AR_DATABASE_URL`, and nothing in the hosting package runs it.
- **Its alerts by email always fail.** The command compares and alerts by itself, without the mail settings.
- **Nobody is told.** A Findings page without advisories says "No findings", with a shield and a tick.

## What changes

- **The reader takes the archive** (D-535): ZIP64, read from the file piece by piece, limits far above today's sizes. A single file beyond its own limit is left out and counted; damage in the structure still refuses everything.
- **An import runs by itself where Airverse is hosted** (D-532): a service `advisories` in the Compose file, from the API's image, at its start when the list is older than a day, then daily. The same command without `--daily` is for cron or a Kubernetes CronJob. It writes to the PostgreSQL server beside a running API; the local data directory still has one owner, so the API is stopped there.
- **The API compares** (D-533): the import records that it finished; the API looks once a minute, claims it with a lease, compares the package lists, opens the Incidents and alerts through its own channels. An Incident is written with its Finding in one transaction, so a crash in the middle loses none.
- **Records of malicious packages** (D-531), 226,392 of the 234,846, are imported and rated critical. OSV gives them no severity, so today's rule would call them "unknown", which opens no Incident. The Finding says to remove the version, not to wait for a fix.
- **The Findings pages say how old the list is** (D-534), and warn when it was never loaded or not for three days. The API logs it once a day.
- **A run every night imports the real archive** (D-536) and fails when we can no longer read it.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-530 | The slice: this one | `advisories_when_hosted` 0.81, confidence 0.79 |
| D-531 | Malicious packages: all of them, critical | First `only_named_versions` 0.83, confidence 0.80. Asked again when the cost was measured and the evidence said how such packages arrive: `all_critical` 0.65, confidence 0.58 |
| D-532 | Where the import runs | `own_service_in_compose` 0.90, confidence 0.88 |
| D-533 | Who compares and alerts | `api_notices_the_import` 0.90, confidence 0.88 |
| D-534 | How the age of the list is told | `page_says_date_and_warns` 0.83, confidence 0.80 |
| D-535 | Size limits | `wide_limits_skip_single_files` 0.95, confidence 0.94 |
| D-536 | How we notice a break | `night_run_real_archive` 1.00 |

## Measured (the archive of 2026-12-24)

| | |
|---|---|
| Archive | 225,772,632 bytes, 234,846 files, 402 MB inflated |
| Stored | 234,844; two are no advisories to us (an entry without a package, an alias of another form) |
| Import into an empty PostgreSQL database | 19 s, 423 MB of memory, 128 MB on disk |
| The same archive again | 11 s |
| Comparing 100 Organizations with 388 packages each | 6.5 s when all is new, 2.0 s again; the API's event loop was never blocked for more than 17 ms |
| The service between two imports | about 100 MB |

Without the 210,057 packages that are bad as a whole: 8 s, 331 MB of memory, 16 MB on disk.

## Honest limits

- **Names are compared, not where a package came from.** A private package with the name of a reported public one is a false alarm. The Finding can be ignored with a reason, for 90 days.
- **The first list brings the backlog.** An installation with Apps in it gets one Incident for each Critical or High advisory of each App within a minute. At most 100 alerts wait for one Organization; what is beyond is in the Console, and the log says so.
- **An alert lives in the API's memory** until it is sent, as before: a crash after the transaction loses the alert, not the Incident.
- **Harden's `--fail-on` still passes** when the installation has loaded no list. Harden changes wait for release 0.3.1.
- npm only, and OSV's records only.
