# 65. The list of known vulnerabilities reaches an installation

**Status:** done, 2026-12-24 (PR 117). Decisions D-530 to D-539.

## What is wrong

Exposure (slice 19) compares the packages of an App with a local copy of the OSV advisories. That copy has never held the real advisories:

- **`vulns:sync` fails for everybody.** The archive of 2026-12-24 is 226 MB with 234,846 files. The reader refuses it four times over: larger than 200 MB, more than 100,000 files, a ZIP64 archive (every archive with more than 65,535 files is one), and one file over 1 MiB. Only fixtures were ever imported. The limits were below the real size on the day they were written: 191,306 of today's records are of 2025.
- **On a PostgreSQL server it opens the wrong database.** It never reads `AR_DATABASE_URL`, and nothing in the hosting package runs it.
- **Its alerts by email always fail.** The command compares and alerts by itself, without the mail settings.
- **Nobody is told.** A Findings page without advisories says "No findings", with a shield and a tick.

## What changes

- **The reader takes the archive** (D-535): ZIP64, read from the file piece by piece, limits far above today's sizes. A single file beyond its own limit is left out and counted; damage in the structure still refuses everything.
- **An import runs by itself where Airverse is hosted** (D-532): a service `advisories` in the Compose file, from the API's image, at its start when the list is older than a day, then daily. The same command without `--daily` is for cron or a Kubernetes CronJob. It writes to the PostgreSQL server beside a running API; the local data directory still has one owner, so the API is stopped there.
- **The API compares** (D-533): the import records that it finished; the API looks once a minute, claims it with a lease, compares the package lists, opens the Incidents and alerts through its own channels. An Incident is written with its Finding in one transaction, so a crash in the middle loses none. A transaction opens 50 Critical or High advisories at most (D-537), so the requests of others go on. An Organization that fails is remembered with the import and tried again every hour (D-539).
- **An archive that we can hardly read is refused** (D-538): more than one record in twenty left out, and more than 20.
- **Records of malicious packages** (D-531), 226,392 of the 234,846, are imported and rated critical. OSV gives them no severity, so today's rule would call them "unknown", which opens no Incident. The Finding says to remove the version and to change the keys that it could read.
- **The Findings pages say how old the list is** (D-534), and warn when it was never loaded or not for three days. The page of one Build gives no date but the rule: only the newest Build of an Environment is compared with later lists. The API logs an old list once a day.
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
| D-537 | After the review: how a large Organization is compared | `rounds_of_fifty` 0.92, confidence 0.91 |
| D-538 | After the review: when an archive is refused | `one_in_twenty` 0.44, **confidence 0.35**; the owner is told |
| D-539 | After the review: what is recorded when one Organization fails | First `date_after_a_full_pass` 0.50, confidence 0.40, with a contradicted requirement (the failed one would read a fresh date). Asked again with a better candidate: `date_and_list_of_failed` 0.82, confidence 0.79 |
| D-534 | After the review: what the page of one Build says | `say_the_rule` 0.77, confidence 0.73 |

## Measured (the archive of 2026-12-24)

| | |
|---|---|
| Archive | 225,772,632 bytes, 234,846 files, 402 MB inflated |
| Stored | 234,844; two are no advisories to us (an entry without a package, an alias of another form) |
| Import into an empty PostgreSQL database | 19 s, 423 MB of memory, 128 MB on disk |
| The same archive again | 11 s |
| Comparing 100 Organizations with 383 packages each | 9.1 s when all is new (9,700 Findings), 4.1 s again; the API's event loop was never blocked for more than 30 ms |
| One App with 5,000 malicious packages, ten requests of its Organization waiting | a request of another Organization takes 0.2 s; before D-537 11.7 s. The comparison takes 32 s, before 12 s |
| The service between two imports | about 50 MB |

Without the 210,057 packages that are bad as a whole: 8 s, 331 MB of memory, 16 MB on disk.

## Honest limits

- **Names are compared, not where a package came from.** A private package with the name of a reported public one is a false alarm. The Finding can be ignored with a reason, for 90 days.
- **The first list brings the backlog.** An installation with Apps in it gets one Incident for each Critical or High advisory of each App within a minute. At most 100 alerts wait for one Organization; what is beyond is in the Console, and the log says so.
- **A package list that arrives in the milliseconds** between the end of an import and the start of the comparison, in a transaction that began before the import, is compared with the new records only after the next import.
- **An older Build is not compared again**, also when it still runs somewhere: its page says so. The packages that a running Shield reports are compared always.
- **An alert lives in the API's memory** until it is sent, as before: a crash after the transaction loses the alert, not the Incident.
- **Harden's `--fail-on` still passes** when the installation has loaded no list. Harden changes wait for release 0.3.1.
- npm only, and OSV's records only.

## Independent review (2026-12-24)

One reviewer, on the commit before the pull request; it reproduced nine defects. All are corrected, each with a test that was red first.

| | Found | Corrected |
|---|---|---|
| High | One Organization with 5,000 malicious packages held its lock for 12 s; ten of its requests used up the connections of all others | Transactions of 50 advisories (D-537) |
| High | An archive in a new shape, with one readable record, counted as a fresh list | Refused (D-538) |
| Medium | One Organization that always fails made every page say that the list was never loaded | The failed ones are remembered; each reads its own date (D-539) |
| Medium | The page of an older Build, or of one without a package list, said "Compared with ..." and "No open Findings" | The rule in place of the date; nothing at all without a list |
| Medium | A stolen release with a fixed version did not say to change the keys | It always says so |
| Medium | One record with the year 0 stopped the whole import | Left out and counted |
| Low | After a clock that was ahead the list never grew old | The newest import counts, and a date in the future warns |
| Low | "Known on" was the time of the import | "Loaded on" |
| Low | 500 very large records did not fit one statement; a directory in another order was read slowly | Batches of 16 MB; entries are read in the order of the file |

Jev on the corrected change: six claims verified (confidence 0.66 to 0.94), none contradicted; `jev_review` and `jev_gate` return `escalate` for low confidence, as for every change of this size.

Two tests that hung on timing or on the version of Node were made firm. Four checks of the ZIP reader have a second one behind them, so that no test turns red when one of them is taken out.
