# 66. "Credential not checked" behind a short cache

**Status:** done, 2026-12-24. Decisions D-540 to D-543. Slices 55, 57 and 63 are what this corrects. (64 and 65 are other pieces of work.)

## What is wrong

SC-12, "Credential not checked", has the severity high: an endpoint gives a changed copy of account A's credential, which is not valid, the data of A. It is reported after one such answer, and one repeat makes it confirmed.

The changed copy is sent right after account A. Many servers and proxies can keep an answer for one second and give it to whoever asks for the same address, without a look at the credential. Behind such a cache the changed copy gets A's answer from the cache, a second later a stranger gets nothing, and the Campaign reports that nobody checks the credential, though the API checks every one. The review of slice 63 found it with a cache that other visitors fill. It is worse than that: without any other visitor it happens in every Campaign.

And the weakness that is there, a cache that hands the data of a signed-in person to a stranger, is not named.

## What it builds

- **Three times** (D-540): the changed copy, a stranger, the copy, a stranger, the copy. A Finding is confirmed when all three copies got A's data and both strangers were refused. Two requests more than before, on at most three endpoints, and only where the first copy was accepted.
- **When an answer is missing** (D-541): once two copies were accepted with a refused stranger in between, only an answer that says otherwise takes the Finding away. Where time or requests end, the owner stops the Campaign, the target asks for a pause (429), or an answer is a failure (none at all, or 500 and above), it stays as unverified. Before the second acceptance there is no Finding, and the check is inconclusive.
- **The cache is named** (D-542): where a copy is refused, account A asks once more and a stranger right after. If the stranger gets A's data, that is SC-17, "Signed-in response open to shared caches" (medium); A asks again before its repeat. Three requests and the repeat, only in this case.
- **A cache does not hide the credential** (D-543): where a stranger gets A's data on the way, the cache is reported and the check goes on. Strangers are asked until two in a row are refused, which shows that nobody else fills the cache, and then the copy. At most ten strangers for an endpoint. Beside a cache only the whole proof counts: nothing is reported half proven.
- **Data that changes:** an answer with other data than before is compared with what account A gets then, one request more. What A does not get either is a guest's, and a refusal.
- **What the report says of the check:** inconclusive as soon as one endpoint accepted a changed copy and it could not be proven, also where other endpoints refused theirs, and however the Campaign ends.

No class, no text of a Finding, no migration and no limit changes.

## Decisions by Jev

| Question | Pick | Probability, confidence |
|---|---|---|
| Next slice | `false_changed_copy` (this one) | 0.80, 0.77 (`records_of_one_account` 0.13) |
| How often the copy has to be accepted (D-540) | `three_with_controls` | 0.61, 0.54 (`as_now` 0.17, `two_in_a_row` 0.14, `four_with_controls` 0.03) |
| When requests or time end in between (D-541) | `unverified_after_two` | 0.48, **0.38** (`unverified_after_the_first` 0.27, `inconclusive` 0.20) |
| What is done when the copy is refused later (D-542) | `ask_stranger_right_after_a` | 0.83, 0.79 |
| After the review: what proves it when a cache answers strangers too (D-543) | `one_more` | 0.75, 0.71 (`two_more` 0.11, `end_at_cache` 0.01). It names a requirement that the pick does not hold to the full: an API that checks well is still reported now and then |

D-541 is low and was followed. An answer that is missing or a failure is treated like the end of the time: that is this ticket's reading of it.

## Measured

Caches that look at the address only and keep an answer for 1, 2 or 5 seconds, 0 to 3 other visitors a second, four endpoints. 1200 Campaigns against an API that checks every credential, and 1200 against one that checks none:

| | Before | First version | Now |
|---|---|---|---|
| Checks every one: Campaigns with a false SC-12 | 280 | 20 | 44 |
| …without other visitors, a cache of one whole second | 60 of 60 | 0 | 0 |
| …the worst kind (one second, one visitor a second) | 27 of 60 | 8 of 60 | 10 of 60 |
| …Campaigns that name the cache (SC-17) | 476 | 660 | 664 |
| Checks none: Campaigns with SC-12 | 528 | 273 | 668 |

Without a cache there is no false one, and all are found. The false ones that are left are marked as confirmed. With three visitors a second and a cache of less than a second SC-12 is found in 7 of 60 where it was in 34: a stranger who is refused twice is rare then.

160 models of an API with 10 to 400 endpoints, one or two test accounts, against the version before:

- one that checks tokens well: every report is the same;
- one that checks no signature: SC-12 in all 160, as before. 4 reports have one Finding of a database condition (SC-18, high) fewer, of six or four; no class is lost;
- one that checks well, behind a cache of one second: a false SC-12 in 160 before and in none now, and the cache is named in all 160. 6 reports have one database Finding fewer;
- one that checks no signature, behind that cache: SC-12 in all 160, and the cache in all 160, which no report named before. In 54 the three Findings of the cache, or the requests for them, take the place of up to three others, most of them in a report that is full with fifty.

## Not in this slice

- Busy caches still give a false SC-12 now and then (44 of 1200 above). So does a cache that is only used for requests with a sign-in and keeps answers for longer: it does give the data to whoever makes up a credential.
- Some servers check and others do not, behind one load balancer: SC-12 needs three accepted copies, so it is found less often than before. With half of the servers 33 of 100 Campaigns instead of 91, with a third 13 instead of 77 (measured by the review). Such an API looks like one behind a cache. The check then says inconclusive, not clean.
- A cache that already had A's answer when the scanner asked as A may be over a second later: then the copy is refused and nobody notices the cache.
- Behind a cache no endpoint counts as one that refuses the changed copy, so the tokens of slice 63 are not tried there.

## Independent review

Seven findings, one of them heavy, each reproduced by the reviewer against the version before.

| # | Finding | Correction |
|---|---|---|
| 1 | High. An API that checks no credential, behind a cache of one second, was in every report before and in none now: the second copy fills the cache for the next stranger | It goes on beside the cache (D-543) |
| 2 | Two accepted copies were lost when the owner stops the Campaign or the target answers 429 | They are reported, unverified, however it ends |
| 3 | "Clean" after an accepted copy where the Campaign ended on the way | Inconclusive is set first |
| 4 | Data of A that changes within seconds counted as a refusal | Compared with what A gets then |
| 5 | Servers that differ behind a load balancer are found less often | Accepted, written above |
| 6 | The ticket called lost SQL injections "reflected values" | Corrected |
| 7 | Caches found this way did not count for the ten that are reported at most | They do |

20 changes that break the corrected code on purpose each turn at least one test red; six did not at first, and got tests. The corrections had no second reviewer.

**Jev at the end:** `jev_verify` finds all four claims supported (confidence 0.37 to 0.74). `jev_gate` doubted one of them, that an API which checks nothing is found with and without a cache (0.33); asked again as two claims with the tests, both are supported (0.79 and 0.97). `jev_review` and `jev_gate` say `escalate`, as in the slices before, for low confidence and without naming a defect (`safe_to_apply` 0.12 to 0.36). The owner is told.

## Acceptance criteria

- [x] No SC-12 for an API that checks every credential behind a cache of one second without other visitors, and the cache is named.
- [x] SC-12 is found and confirmed for an API that checks none, with and without such a cache, and in the reference API.
- [x] A check that could not be finished is inconclusive, however the Campaign ends.
- [x] On 160 models of an API that checks well every report is the same as before.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.
