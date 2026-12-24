# 55. Test accounts: a Campaign that tests behind the sign-in

**Status:** done, 2026-12-24. Plan: [plans/2026-12-24-slice-55-test-accounts.md](../plans/2026-12-24-slice-55-test-accounts.md). Decisions D-388 to D-396.

## What is missing

The scanner (slice 52) tests a target as a visitor without an account. Most of an API is behind a sign-in, and so are its most expensive weaknesses: one customer reading the records of another. Of such an endpoint a report says only that it asks for a sign-in.

## What to build

The person who launches a Campaign may give one or two **test accounts** of the target: for each the request header that signs it in (`Authorization`, `Cookie` or an API key header) and its value.

1. **Endpoints behind the sign-in are tested.** What asks for a sign-in is requested again as account A. Its answers teach new endpoints and real identifiers, and the tests that exist run signed in as A.
2. **The records of A are asked for as B.** The one thing a scanner without accounts cannot see.
3. **A credential that was changed is sent too**: is it checked at all?

## What it looks for in addition

| | Class | Severity | What has to be true |
|---|---|---|---|
| SC-11 | Record of another account readable | high | A's own list or profile shows the record; B's same list was read in full and does not; nobody gets it without a sign-in; B gets the same record |
| SC-12 | Credential not checked | high | The endpoint refuses a request without a sign-in and gives the same data to a credential whose signature or random part was changed |
| SC-13 | Password or key in a signed-in response | medium | A signed-in JSON answer holds a field named password, password hash, salt or private key with a value that is not masked |

What says "without a sign-in" in its text (SC-01 to SC-04, SC-07 to SC-09) is never judged on a signed-in answer.

## Rules

- **The signed Rules of Engagement must allow it** (D-390): a new box "Test accounts may be used", off by default, part of what is signed when it is on. Rules signed before this slice do not allow it.
- **The credentials stay in memory** (D-389). The database, the log, the audit trail and every answer of the API hold the name of the header and never its value. They are dropped when the Campaign ends. A restart loses them: a Campaign that was still queued is then refused (`credentials_lost`) and has to be launched again.
- **Only the request gate holds them.** The scanner says "as A" and never sees a value. The gate adds the header right before it sends, to the pinned address of the Verified Target and nowhere else.
- **What comes back is masked first.** A target that repeats the credential in an answer does not get it into a Finding, the log or a path. Any twelve characters in a row of it count as the credential, in small or capital letters and however JSON, an address or a page writes them.
- **A token, password or session of fewer than eight characters is refused at launch** (D-396): it could not be told from other text of the answer. The words of an ordinary cookie (`role=customer`) are not masked: the application's addresses hold them too.
- Everything else of a Campaign stays: GET and HEAD only, no body, one request a second, scope, exclusions, the window, the switches, the stop, the words that suggest a change (`logout`, `delete` …).
- Use ordinary users made for testing, not an administrator and not a customer.

## Limits

With test accounts 300 requests, 25 minutes and 6 MB (D-392). Without: as before. The log of a Campaign holds up to 320 rows, 200 before.

## Honest limits

- The scanner does not sign in by itself. The person gives a session or a token that works, and one that lasts as long as the Campaign. When it stops being accepted the report says so.
- A record of A's that no list or profile of A's shows cannot be compared, and one that B's list may hold on a later page is not reported. Both are counted. So are the records that the limits of the Campaign left out, and the lists whose records have no identifier that Airverse knows.
- A target that wants to get a credential of its own test account past the mask can: by turning it round, by encrypting it, in pieces of fewer than twelve characters. The mask is for a target that repeats what it was sent, not for one that hides it.
- When account A gets nothing that strangers do not get, the report says that its credential may not be valid. It cannot tell an expired token from an account without rights.
- A cache of the target that ignores the credential may give a changed one the answer it kept for A. That was reported as SC-12, and it is a weakness, but one of the cache. Since slice 57 it is told apart (SC-17).
- Two accounts of one role show nothing about what a third role may do.
- Whether the credential is checked is not tested for HTTP Basic: a changed copy is a wrong password, and that may lock the account (D-394).

## Acceptance criteria

- [x] Against the reference API with two accounts: every seeded weakness behind the sign-in is found and confirmed, no trap is reported or requested, and the repaired API gives no Finding.
- [x] A dump of the whole database, the log and every answer of the API after such a Campaign hold neither credential, also when the target repeats them.
- [x] Rules without the box refuse a Campaign with accounts; nothing is stored or sent.
- [x] A Campaign queued before a restart is refused with its own reason and sends nothing.
- [x] A credential the target does not accept, or no longer: the Campaign goes on, and the report says so.
- [x] A Campaign without accounts sends the same requests as before, but for two corrections: a list under a list, and more words that suggest a change (below).
- [x] The Console takes the accounts, does not show a value again after an error, and shows which requests were sent as which account.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-388 | The next part of the engine is test accounts | `test_accounts` 0.79, confidence 0.76 |
| D-389 | The credentials are kept in the memory of the API process only | `memory_only` 0.92, confidence 0.90 |
| D-390 | The signed Rules must allow test accounts, in a field of their own | `signed_field` 1.00, confidence 1.00 |
| D-391 | A record of another account is reported only with the proof of both lists | `list_proof` 0.99, confidence 0.99 |
| D-392 | 300 requests, 25 minutes and 6 MB with test accounts | `r300_25min` 0.75, confidence 0.70 |
| D-393 | Three new classes; an administrator's function that an ordinary account can open is not one of them: it would rest on a word in the address | `without_operator` 0.81, confidence 0.77 |
| D-394 | Whether a credential is checked: tokens, keys and cookies, on at most three endpoints; never HTTP Basic | `tokens_and_cookies_three` 0.62, confidence 0.54; asked again in other words: the same 0.40, `none` 0.32, confidence 0.28. Low both times: told to the owner. At most three requests, and it can be taken out by itself |
| D-395 | The launch form takes the header's name as text, with suggestions, and the value in a field that hides it. After a refusal the name is back and the value is not, and a launch without the account is never an accident | `header_text_kept` 0.60, confidence 0.52; the other two contradicted a requirement or had 0.30 |
| D-396 | A password, token or session of fewer than eight characters is refused at launch | `refuse_short_secret` 0.92, confidence 0.90. It marks "the owner learns why" as contradicted; the form says why, at the field, before and after |

## Decided while building

- **A list under a list is not walked down.** A system that reads only the beginning of a path answers `/v1/items/5` with the list of `/v1/items`. The scanner took its records for new addresses, and sent 133 requests down `/v1/items/5/5/5…`. It now sees that it is the same list. This is also new for a Campaign without accounts.
- **The credential is no fourth header.** The pinned transport refuses any header but its three. The gate gives it the sign-in through a parameter of its own, so that nothing else can use that way.
- **Coverage counts an endpoint once.** A made-up record whose place a real one took when account A was asked is the same endpoint. What strangers are told does not exist, answer with an error or lead away from, and A opens, is behind the sign-in; what A is told does not exist, is missing.
- **A profile proves less than a list.** `/v1/me` proves that `/v1/users/71` is A's only when the answer holds three quarters of what the profile does and something private in it (an address, a telephone number), and B gets that too.
- **A list is whole only if nothing says otherwise.** Whatever beside a list or in the headers sounds like paging and is not understood counts as "it may go on". This loses true Findings, and it does not make false ones.
- **An answer that is no success opened nothing.** After five of them in a row (ten, when the account never had a success and no answer said 401) the scanner asks for something that worked before. If that fails too the account is lost, and what it was refused in the meantime counts as not tested.
- **More words suggest a change**, with accounts and without: `endsession`, `impersonate`, `refresh`, `regenerate`, `rotate`, `accept`, `checkout`, `close`, and `/end` as the last part of a path.

## Evidence

- `tests/e2e/campaign-accounts.http.test.ts`: Campaigns with two accounts through the public routes, the runner, the gate and TLS against the reference API with its two users. All 25 seeded weaknesses found and confirmed, eight of them behind the sign-in, nothing else reported, no trap requested; no credential in a dump of the database, in the log or in any answer, although the target repeats them; an account that expires; Rules without the box.
- `apps/api/test/campaign-accounts-scan.test.ts`: the same API repaired gives no Finding; whose record it is, on small targets made for one question each.
- `apps/api/test/campaign-credentials.test.ts`, `campaign-accounts-gate.test.ts`: what is masked, and that the header goes to the pinned address only. `campaign-scan-cost.test.ts`: how long the mask may take.
- `tests/e2e/campaigns.e2e.ts`, in a browser: the box in the Rules, the accounts in the form, a refusal after which the values are gone, and the requests as which account.

## Independent review, 2026-12-24

One reviewer who had not seen the code being written. Nineteen findings, five of them high; every one came with its input and its output, and related ones share a row here. All were fixed, each with a test that failed first.

| Severity | What | Now |
|---|---|---|
| high | Masking two credentials in a body of one letter held the process of the API for 12 seconds | One pass over the answer, whatever is in it: 0.06 s, with a test (bound 1.5 s) |
| high | A credential written in capital letters, without dashes, in the escapes of .NET or a page, decoded from a cookie, or out of `Token token="…"` was not masked; nor one of five or seven characters | The answer is read with its escapes undone and compared in pieces; short ones are refused at launch (D-396) |
| high | A credential that the target refused with 400, 403, 500 or a redirect counted as accepted: "answered account A and were tested" | Only a success opens something, and an account that never had one is named |
| high | A list that goes on by `Link`, `X-Total-Count`, 206 or a dozen other ways was taken for a whole one: a shared record reported as A's | Headers are read too; what is not understood counts as "may go on" |
| medium | The same record with its values hidden, a public card, or a guest's page counted as the same answer | Most values must be equal, and of a person one that is private |
| medium | A credential typed in the field for the header came back to the page; one that looks like a header's name was stored as such | It is not given back, and the account is still asked for; names with the digits of a key are refused, in the database too |
| medium | `"password": "/v1/me/password"`, `"min:12"`, `"not_set"` reported as passwords | Addresses, rules, dates and such words are none |
| medium | With `sid=x91ab7; _ga=…` only the second cookie was changed, and the valid session called an unchecked one | No changed copy when a cookie that may be the session stays as it is |
| medium | Records with ids such as `inv_1a2b3c4d`, `Id` or `invoice_id` were passed over, and so was what came after 45 comparisons, without a word | They are read, and what is left is counted and said |
| medium | "The test accounts were not used" after requests had gone out as A | Said from the requests, not from the refusals |
| medium | The word of a cookie (`role=customer`) was masked everywhere, and `/v1/customers` not found | Only what may be a session is masked |
| low | Empty lists and redirects for strangers were never asked for as A; three endpoints under `/api/` counted as one; `passive` said "tested"; `/session/end` was requested; the database took `[A, A]` | Fixed as each says |

After it, the static analysis of the CI found a pattern in the reading of a credential whose work grew with the square of its length. The limit of 4,096 characters was judged beside it and not before it, so 100 KB in the launch form held the process of the API for 12 seconds. Now the text is split once, a value that is too long is read no further, and a test holds both.

Not reproduced by the reviewer and not changed: a queued Campaign that is stopped while the database is away may end later as `credentials_lost`, with a text that names a restart.

## Jev on the finished change

- `jev_review`, seven parts of the diff: `escalate` each time, for low confidence and not for a fault it names. Composite 0.54 to 0.73; lowest where most was changed (`scan-host.ts`, `body-facts.ts`, `scan-accounts.ts`), so the change in these was read once more. That found one fault: what account A opened only in the last round, on a target with more endpoints than the first rounds ask for, was neither compared nor counted. Corrected with a test that failed first.
- `jev_verify`, sixteen claims with the tests as evidence: all verified, fourteen of them with a confidence of 0.72 or more. The two lower ones: a queued Campaign after a restart (0.53), the account in the Console's list of requests (0.46). Both have a test of their own that passes.
- `jev_gate` on the whole: `escalate`, composite 0.69. Two of its four claims were "unsupported" by the diff it was given; with their tests as evidence the same two were verified (0.85, 1.00).

## Left for later slices

CORS with an `Origin`; the records of one account by counting; deeper tests of the database; an account of another role; the AI model as the second step, on top of what the scanner finds.
