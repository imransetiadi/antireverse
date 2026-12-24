# 56. The Console says when an App runs an outdated Shield

**Status:** built and reviewed, 2026-12-24. Plan: [plans/2026-12-24-slice-56-outdated-shield.md](../plans/2026-12-24-slice-56-outdated-shield.md). Decisions D-420 to D-430.

## What is missing

Shield 0.3.0 closed two holes: on Windows a Rule on a path could be passed by, and a virtual patch about a name in the query could be passed by. The change log says so. A customer who does not read it goes on with 0.2.0 and with a Console that shows every Rule in enforce.

Every batch of Events names the version of the Shield that sent it (`sdk`). The API checks the field and forgets it.

## What to build

1. **The API keeps which versions report** (D-421): per App Environment and version, when it was first and last seen. The last time is written again only when it is ten minutes old, so most batches write nothing. At most ten versions are kept per App Environment; the one unseen for the longest goes first. Only `shield-node` counts, and only a version as Shield is published: three plain numbers of at most four digits (D-428). Whoever holds a Shield key chooses that text, and the Console repeats it in a warning.
2. **`GET /v1/apps/:appId/setup`** answers them beside the set-up steps, for all Environments of the App (D-430). The pages of an App and the list of Apps ask for that answer anyway, so there is no further request. Read only; a grant on the App opens it.
3. **Which versions run now** (D-427): those seen within the last hour. When none was, the one seen last. After an upgrade the old version goes about an hour after its last report, also when nobody comes any more; and an App without visitors keeps the version it reported last.
4. **What is said** (D-423):
   - A **warning** when a version that runs is older than a release that closed a hole in Shield. It has one line for each Environment, with at most three of its versions and the number of the others, and one for each hole: the release that closed it and what it was (D-429).
   - On the set-up page, **one quiet line** for any other version that is older than the newest release.
   - Nothing about a version that is newer than this Console knows.
5. **Where** (D-424): the warning stands under the tabs on every page of that App, with a link to the set-up page; the list of Apps has a word beside such an App; the set-up page lists the versions with their times and the command that installs the newest.
6. **Who knows which release closed a hole** (D-426): a list beside `RELEASED_VERSION` in the Console. A test reads the change log: a released version with an entry marked **Security** for Shield that is not in the list fails it, and so does the other way round.

## What does not change

Shield, Guard and Harden; what Shield sends; the answer to a batch. No request leaves the server to ask which version is newest.

## Honest limits

- The version is what the sender says. Somebody with the Shield key can name another; that hides a warning or makes one, and does nothing else. No word fits into it.
- The API of before this slice did not keep the version: an App shows nothing until its next batch.
- An App that never sends an Event (no visitor since the update of the API) is not told.
- A Shield process that is silent for more than an hour while others of the same Environment report is not counted as running. While nobody reports for more than an hour, only the version seen last counts: a fleet that is half upgraded and has no visitors at night is told of the other half with the next report.
- The last time is exact to ten minutes, so an old version goes 50 to 60 minutes after its last report. A Shield whose requests come less than once an hour is told of in the hour after each.
- The one hour is measured with the clock of the Console, the reports with that of the API. A clock that is wrong by more than an hour shifts the rule by that much.
- A Shield built by the customer that names itself with a pre-release or a build (`0.3.1-rc.1`) is not kept. Shield was never published so.
- Guard and Harden name no version to the API. Their versions are not told.
- A Console older than a release does not know it: it says nothing about a hole that a newer release closed.
- Nobody is told by mail or webhook. The message stands in the Console.

## Acceptance criteria

- [x] After a batch the answer of the set-up route holds the version with first and last time seen; two versions that report at once are both there; another Organization's App is 404, and a Member with a grant on another App only is refused.
- [x] A second batch within ten minutes writes nothing; one after that moves the last time; a batch with an older clock does not move it back.
- [x] The eleventh version takes the place of the one unseen for the longest. A name other than `shield-node`, or a text that is not three plain numbers, is not kept, and the batch is accepted.
- [x] The table is in the export, in the retention list, and goes with the Organization.
- [x] The warning stands on every page of the App while a version with a known hole runs, for that Environment, and is gone an hour after the last report of the old version, also when nobody comes after the upgrade.
- [x] The list of Apps marks such an App and no other.
- [x] The set-up page lists the versions; an older one without a hole gets the quiet line; one newer than the Console knows gets none.
- [x] A release with a Security entry for Shield that is missing in the list fails a test, seen failing.
- [x] An API that does not name the versions, or an answer that fails, leaves every page as it was.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-420 | This slice before "a file that pages load carries what is planted" | `console_tells_of_an_outdated_shield` 0.51 (confidence 0.43), over `carrier_is_a_file_that_pages_load` 0.44. Low confidence, about the order only |
| D-421 | A row per App Environment and version, written again after ten minutes, ten at most | `row_per_version` 0.98 (0.98) |
| D-422 | Running is what was seen within one hour before the latest report. **Replaced by D-427** | `one_hour_before_the_latest` 0.41 (0.31), over `last_day_or_the_latest` 0.30. **Low confidence** |
| D-423 | A warning for a hole, a quiet line for any other older version | `warn_for_holes_mention_newer` 0.78 (0.74) |
| D-424 | On the App's pages, in the list of Apps and on the set-up page | `app_pages_list_and_setup` 0.63 (0.57), over `banner_everywhere` 0.21 |
| D-425 | A route per App. **Replaced by D-430** | `route_per_app` 0.77 (0.72) |
| D-426 | A list in the Console, checked by the change log | `constant_checked_by_the_change_log` 0.94 (0.93) |
| D-427 | After the review: running is what was seen within the last hour; when nothing was, the version seen last | `last_hour_or_else_the_latest` 0.60 (0.53) |
| D-428 | After the review: only three plain numbers are kept | `plain_numbers_only` 0.69 (0.64), over also `-alpha.N`, `-beta.N` and `-rc.N` 0.21 |
| D-429 | After the review: one line for each Environment, each hole once | `one_line_per_environment` 0.89 (0.87) |
| D-430 | After the review: the versions come with the answer of the set-up route | `in_the_setup_answer` 0.89 (0.87) |

No requirement was contradicted by a pick.

## The review, and what was done

One independent reviewer, on the built slice with a PostgreSQL 16 server and a browser: nine findings. No tenant leak, no refused batch and no lock problem.

| | Finding | What was done |
|---|---|---|
| 1 | `apps/api/test/db.test.ts`, which lists the migrations, failed on the branch: the author had run the files that seemed to belong to the change | The migration is in the list; the whole `api` project was run |
| 2 | An App with few visitors went on being warned after its upgrade with no end, against the acceptance criterion: the hour was counted back from the latest report and not from now | D-427 |
| 3 | Ten batches with versions such as `0.0.9-call-support.evil.example` put ten warnings with that text on every page of the App, 694 px high, 1,414 on a phone | D-428 and D-429 |
| 4 | The list of Apps took about 70 % longer (25 Apps: 456 to 776 ms with the database a millisecond away) and other Organizations waited meanwhile: one more request for each App | D-430: no further request |
| 5 | An answer about the versions that takes long held back every page of the App | D-430: it comes with the set-up, which the pages have waited for since slice 16 |
| 6 | An API process whose clock is ahead hid a version that ran | D-427 |
| 7 | Three tests passed with the code wrong: nothing asked for the versions as a Member; a page that hands `null` to the notice; an entry of the change log that says **Security** elsewhere than at its start | A test for each |
| 8 | "How to upgrade" on the set-up page of another Environment left that Environment | The link goes down the page and keeps the address |
| 9 | "Runs now, the newest version" was said by a Console that is older than a release, and the plan named a file that did not change | "the newest version this Console knows"; the plan is right |

The corrections were not read by a second reviewer. Each has a test that fails without it.

Jev on the final diff: review `escalate` for low confidence and a diff that is too long for it (composite 0.68, safe to apply 0.64, correctness 1.51 of 2, no defect named). Seven of eight claims were verified at 0.74 to 0.97. The one about access it doubted, and verified at 0.46 when the tests of it were given as evidence.

## Tested

- The whole `api` project as CI runs it: 2,831 tests. `console` and `protocol`: 4,616. On a PostgreSQL 16 server the files of this slice, the grants and the upgrade check.
- `outdated-shield.e2e.ts` in a browser: a server on 0.2.0 and one on the newest version report; the warning on a page of the App, the word in the list of Apps, the way to the versions, and the upgrade. Each state is scanned for accessibility.
- 20 rules broken on purpose before the review and 13 of its corrections; each turns a test red (one did only after a test was added).
