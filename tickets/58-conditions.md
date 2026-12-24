# 58. Database injection without an error text

**Status:** done, 2026-12-24. Decisions D-446 to D-453. Slices 52, 55 and 57 are the engine this adds to.

## What is missing

The scanner finds a value that is glued into a database query only when the answer shows the error text of the database after a quote (SC-05). Most applications hide that text. The weakness is then still there, and the report says nothing.

## What it looks for in addition

**SC-18, "Value becomes part of a database query", high.** The same request is sent with a true and with a false condition in one value. The answers follow the condition: with the true one the endpoint gives what the plain request gives, with the false one it does not.

| Value | True | False | Where it works |
|---|---|---|---|
| A number `7`, in a query or as the last part of a path | `900000010-900000003` | `900000010-900000002` | A number put into a query without quotes |
| A text `v` | `v' AND '4822' > '4821` | `v' AND '4821' > '4822` | `= 'v'`, and `LIKE '%…%'` with an empty value |
| A text `v` | `v%' AND '4822' > '4821` | `v%' AND '4821' > '4822` | `LIKE '%v%'` |

## Rules

- **No `OR`, no comment sign, no second statement, no delay, no read of a table** (D-447). A comment would cut off the rest of the query, such as the filter on the customer. The values are fixed text in the protocol. In a plain filter, `AND` only narrows. Where it does not: see "What a condition may do".
- **Nothing but the server's evaluation tells the two of a pair apart** (D-453). The texts have the same words in another order, so a search by words or by likeness finds the same for both. The calculations begin with the same number, a large one: a reader of the first number opens no record at all.
- **No excluded record.** The path itself, the path with its first number and the path with the result of the calculation are checked against the exclusions before anything is sent. The false calculation gives the number after the value; when that record is excluded, the path is not tested.
- **Proof** (D-449, D-451): five true and five false conditions with numbers of their own, in a fixed order that does not repeat itself after one to eight requests, so that no row of up to eight servers in turns fits it. Every true answer is the plain one; no false answer is. Then the Finding is stored, and one more request confirms it.
- **What is compared** (D-448): JSON as the comparison of the test accounts does it (the same record, the same list, most values equal). Pages by their pieces of text: the true one has at least half of the plain page, and more pieces follow the conditions (in every true answer, in no false one) than come and go in another way. The repeat is judged by the same pieces.
- **Last of all** (D-452): after every other test, with the requests that are left. A value that changes nothing costs two requests, another one without the weakness one to four, one with it eleven.
- **The example of the description** (D-450): a parameter that may be left out keeps the example of the owner's document for the tests. The plain request of the endpoint stays without it. An example that reads like a change (`delete`) is dropped.
- **Clean means that every value tried gave an answer to its conditions.** A refusal (401, 403, 406), an error of the server, no answer, or requests that ended before the last value make the check inconclusive. When none was tried it did not run.
- Values in a query need "Allow query strings" in the signed Rules, as before. A calculation in a path needs no query. Nothing of this at `passive`.

## What a condition may do

The endpoint that has the weakness runs the condition as part of its statement. The review tried what that means:

- Under a negation a false condition finds more: `NOT (kind = '…')`, `id NOT IN (SELECT … WHERE kind = '…')`. A GET endpoint that deletes or writes with such a statement touches more rows than with the plain value.
- A value that a GET endpoint stores (`UPDATE … SET nick = '…'`) is stored as the result of the condition.
- The false calculation is the next number: an endpoint that counts views counts one on that record, as a plain request for it would.

The scanner sends GET only and asks for no address whose name suggests a change. An owner who has endpoints that write on GET excludes them in the Rules. The README says so.

## Honest limits

- A value for which the plain request gives no data is not tested, and is not counted as tested.
- A number parameter without an example is tried as a text only.
- A JSON list whose records have no identifier and which has a member that changes each time (`took`) is never the plain one again: nothing is found, and the check says clean.
- A page of which more pieces come and go by themselves than follow the condition is not reported.
- A sort order, a value inside a function or a list with brackets, and a `LIMIT` of MySQL (it takes no calculation) are not found.
- Only the last number of a path, and values in a query. Not headers, not cookies, not a body: the scanner sends none.
- With more than about 45 endpoints that take a value, the 180 requests end before this test begins. The report then counts the check as skipped.
- An endpoint that is meant to calculate is reported as well. The text of the Finding says so.
- It does not say which database it is.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-446 | The next part of the engine is injection without an error text | `blind_injection` 0.73, confidence 0.68 (`count_records_signed_in` 0.15) |
| D-447 | A calculation for numbers, conditions with `AND` for text; never `OR`, a comment or a delay | `calculation_and_narrowing` 0.96, confidence 0.95 |
| D-448 | JSON, and pages by a measure of similarity with a margin | `json_and_similar_pages` 0.84, confidence 0.81. The margin is stricter since D-451 |
| D-449 | Two rounds in crossed order before a Finding is stored | `two_rounds_crossed` 0.80, confidence 0.76. Replaced by D-451 |
| D-450 | The example of an optional parameter is kept apart and used by the tests only | `example_for_tests` 0.98, confidence 0.98 |
| D-451 | After the review: ten conditions in a fixed order that fits no row of up to eight servers; on pages more must follow than comes and goes | `ten_fixed_and_most_lines` 0.93, confidence 0.92 |
| D-452 | After the review: the conditions come after every other test | First `none` 0.24 beside `after_all_others` 0.24, **confidence 0.09**. Asked again with the order of the tests written out: `after_all_others` 0.46, **confidence 0.35**, with the requirement "nothing found before is lost" contradicted. Built so, and also after the second visit of endpoints, which is what the contradiction points at. For the owner to know: on a large API this test may not run |
| D-453 | After the review: the same words in another order; large first numbers and the exclusions checked for the result | `same_words_and_large_numbers` 0.82, confidence 0.78 |

## The independent review

Eleven findings, all reproduced again by a failing test or by reading, and corrected or written down:

| | Finding | What became of it |
|---|---|---|
| 1 | High: a page with a random block was reported in up to 37 of 60 scans | D-451: 0 of 60 for each of the three sizes |
| 2 | High: a safe search by likeness (`pg_trgm`) was reported | D-453 |
| 3 | High: four servers in turns, two of them updated, were reported | D-451 |
| 4 | Medium: "conditions only narrow" is not true under a negation or in a value that is written | The texts are corrected, "What a condition may do", README |
| 5 | Medium: the calculation opened a record that the Rules exclude | Checked before sending |
| 6 | Medium: an open redirect and a reflected marker were not found any more | D-452 |
| 7 | Medium: "clean" where conditions were refused or not tried | Inconclusive, or not run |
| 8 | Low to medium: four cases that are missed | Two are found now (an application that gives everything after an error, a parameter named like an address), two are limits above |
| 9 | Low: a calculator is reported | The text of the class says so |
| 10 | Low: one weakness, two Findings | One for the endpoint |
| 11 | Low: D-450 was not recorded | Recorded |

## Jev on the finished work

`jev_verify`: seven of seven claims verified, two of them for a person to look at (nothing sent at passive, 0.77; servers in turns, random page and likeness, 0.35). `jev_review` and `jev_gate`: `escalate`, for low confidence and the reach of the change; the gate found "no `OR`, comment, second statement or delay" unsupported by the extract it was given, and the test in `packages/protocol/test/campaign-scan.test.ts` that lists every value holds it. No contradiction was named.

## Acceptance criteria

- [x] Against a real database (PostgreSQL in the test process) and queries that are put together from text: a number, a text with `=`, a text with `LIKE`, a path; each is found and confirmed. The same queries with parameters give no Finding.
- [x] A search by words or by likeness, a page that repeats the word, up to eight servers in turns, a random answer, a page with a random part and a reader of the first number give no Finding.
- [x] Every value that was sent is one of the table; none holds `OR`, a comment sign or a second statement.
- [x] Against the reference API every seeded weakness is found and confirmed, no trap is reported or requested, the repaired API gives no Finding.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.
