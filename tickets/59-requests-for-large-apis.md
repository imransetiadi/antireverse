# 59. Enough requests for an API of a hundred endpoints

**Status:** built, 2026-12-24. Decisions D-454 to D-459. Slices 52, 55, 57 and 58 are the engine this changes.

## What is wrong

A scanner Campaign ends after 180 requests, or 300 with test accounts. Measured with a model of a usual API (half of the endpoints are lists with two parameters, half are records):

| Endpoints | All open | Three in four behind a sign-in, no account | One test account | Two |
|---|---|---|---|---|
| 20 | 183 | 92 | 189 | 203 |
| 40 | 323 | 136 | 329 | 359 |
| 60 | 463 | 192 | 469 | 513 |
| 80 | 603 | 236 | 609 | 669 |
| 90 | 673 | 277 | 679 | 745 |
| 100 | 743 | 292 | 749 | 823 |
| 200 | 1,443 | 536 | 1,449 | 1,599 |

So from about 20 open endpoints on, something is left out, and on a large API the last tests (database conditions, slice 58) do not run at all. The report says so, but the owner wanted the test.

## What changes

- **At most 800 requests, 40 minutes and 16 MB** for every scanner Campaign, with test accounts or without (D-454). Still one request a second, one at a time: the target feels no more at any moment than before.
- **It ends when nothing is left.** A small API takes the requests and the time it took before.
- The plain round, one request for each endpoint before any test, may take 300 of them (110 before).
- **A Campaign that ended names no budget it may not have had** (D-456): "All the requests that a Campaign may send were used up." The budgets of before were 180 and 300, and a Campaign does not say which it had.
- **The signed part has a share that a large API cannot use up on lists** (D-457): a record of a list that account A has just opened is asked for before the next list, at most 150 requests as A and 80 as B come before the tests of values, and a last round takes what those leave.
- **An endpoint that got its first request late gets the tests of values too.** Before, those were planned once.
- **A window of the signed Rules that closes ends a Campaign in order** (D-458): the time until then counts as the time that is left. No request goes out after it either way.
- **The report says how many endpoints were requested but not given every test** (D-459), and that an inconclusive check may be so because of the limits. The end of a scanner Campaign reads "The scanner came to its end. The report says what was tested and what was left."
- The log of a Campaign holds up to 840 rows (320 before).
- **While a Campaign runs its page shows the last 100 requests** (D-455), and says how many there are. Once it has ended the page shows all of them.
- The launch page says that the session of a test account has to last as long as the Campaign, up to 40 minutes.

## What stays

The rate, the scope, the exclusions, the stop, the switches before every request, 50 Findings, 200 listed endpoints, one Campaign for an Organization and a host at a time, two for a server. The stand-in and the AI engine keep their budgets.

## Honest limits

- An API of more than about 100 endpoints with parameters (90 with two test accounts) is still not tested fully. The report says what is left. Two Campaigns with different lists cover it.
- A Campaign of 40 minutes holds one of the two places of an installation for as long. A third Organization waits, and the page says "Queued" without a time.
- The page of a running Campaign shows 100 rows, and the Console still reads the whole log from the API every five seconds: 1 MB at worst.
- API and Console are updated together. An older Console cannot read a log of more than 320 rows, as with slice 55.
- In time and bytes nothing is kept back for the repeats: where one of these runs out, a Finding seen last stays unverified.
- The signed Rules never named a number of requests. Rules signed before this version allow the larger number too; the launch page shows it before the phrase is typed.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-454 | One limit of 800 requests and 40 minutes for every scanner Campaign | `one_limit_800` 0.49, **confidence 0.40**, over `by_listed_endpoints` 0.21 and `owner_chooses` 0.15; no requirement contradicted |
| D-455 | The page of a running Campaign shows the last 100 rows of the log and their number | `last_100_while_running` 0.69, confidence 0.63, over `all_rows_always` 0.26 |
| D-456 | For the scanner, the reason of an end names no number | `no_number_for_the_scanner` 0.87, confidence 0.84, over `new_engine_version` 0.10 |
| D-457 | A record comes right after its list; the first round has a share, the last one none | `record_follows_its_list` 0.56, **confidence 0.47**, over `higher_caps_only` 0.18. Asked with shares of 200 and 100; 150 and 80 were built, because 200 and 100 left three tests of values at 400 endpoints |
| D-458 | The scanner stops in order before the signed window closes | `stop_in_order_before_it_closes` 0.89, confidence 0.87 |
| D-459 | The report counts the endpoints that were not given every test | `count_partly_tested` 0.90, confidence 0.88 |

## Independent review

One reviewer, on the first version, six findings. All were reproduced.

| | Finding | What was done |
|---|---|---|
| 1 | High. From some 240 endpoints on, no record of A was asked for as B: 14 Findings before the slice, none after. At 96 endpoints 13 of 36 records were left out | D-457. Test: 200 and 400 endpoints with a weakness in every record; 60, 90 and 170 endpoints compared or asked for to the last one |
| 2 | High. The browser journey still expected the old sentence of the launch page | Corrected, and run |
| 3 | Medium. "200 known, 200 tested" where the tests of values had not reached 83 of them, and the wrong reason for an inconclusive check | D-459, and the late endpoints |
| 4 | Medium. A window that closes during the longer Campaign ended it as failed | D-458 |
| 5 | Low. Two of the new tests did not see what they were named for | The tests ask for it now; each was seen failing with the code broken |
| 6 | Low. An older Console cannot read the longer log | A named limit |

After the corrections the scanner was run against the version before this slice on 90 models of an API (10 to 400 endpoints, none, some or all of them open, no account to two): no class of Finding is seen less often in any, and records of another account are found 40 times instead of 14 at 240 endpoints. The corrections were read by nobody else.

Jev on the final diff: all four claims of completion verified (0.97, 1.00, 0.85, 0.68). The review and the gate answered `escalate` for low confidence, with no defect named (composite 0.57 and 0.59, safe to apply 0.23 and 0.19; the gate, which also saw the tests, 0.48).

## Acceptance criteria

- [x] An API of 100 endpoints is tested fully, open or with one test account, and one of 90 with two: nothing is left for want of requests, and a database query built from text in its last endpoint is found.
- [x] A small API gets the same requests as before.
- [x] An API that is too large still gets records of account A asked for as B, and values tested; the report says what was left.
- [x] A Campaign whose signed window closes ends in order before it.
- [x] The page of an older Campaign states no budget that is not its own.
- [x] The database takes row 840 and refuses row 841.
- [x] While a Campaign runs its page shows the last 100 requests and their number; afterwards all of them.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.
