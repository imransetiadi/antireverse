# 57. More checks for APIs: another website, an old version, a session cookie, a shared cache

**Status:** built and reviewed, 2026-12-24. Decisions D-397 to D-399 and D-440 to D-445. Slices 52 and 55 are the engine this adds to.

## What is missing

The scanner tests what an endpoint gives and to whom. It does not test who may read an answer from another website, whether an old version of the API is still open, how a session cookie is sent, and whether a cache keeps a personal answer.

## What it looks for in addition

| | Class | Severity | What has to be true | Requests |
|---|---|---|---|---|
| SC-14 | Any website may read with the visitor's cookies | medium | Asked with the `Origin` of a made-up website, the answer names exactly that website in `Access-Control-Allow-Origin` and says `Access-Control-Allow-Credentials: true` | At most three, on endpoints that differ in the first parts of their path; reported once for the host |
| SC-15 | Old version of the API without the sign-in | high | `/v3/x` asks for a sign-in; `/v2/x` or `/v1/x` answers without one with a list of records that have identifiers, with the record that the address names, or with nine tenths of the names that account A gets from the new version and as full as there (D-445); no API description calls the old address open; the address of nothing beside it is not answered with data | At most two versions for each of four endpoints, and one control request for each place; a version that fails once is not asked again |
| SC-16 | Session cookie without Secure or HttpOnly | low | An answer sets a cookie that is named like a session or a token by a whole word of its name, has a value of at least 12 characters, is not being deleted, and lacks a flag. Names that say something about a session (its end, its server), CSRF values and cookies of analytics tools are none | None: answers that were read anyway, at `passive` too, also of a page whose body cannot be read; one Finding for each answer that gives a cookie not named yet, five at most (D-444) |
| SC-17 | Signed-in response open to shared caches | medium | Strangers do not get the answer that account A gets, and it says `s-maxage` or `public` with a `max-age` above 0, nothing that takes it back (`private`, `no-store`, `no-cache`), and no `Vary` that names the header of the account; for an account that signs in with a cookie or a key in a header of its own, `max-age` alone is enough (RFC 9111, 3.5). Or a request without a sign-in gets the same answer right after account A | None for the first; for the second one more request as A on the three endpoints that get a changed credential, and one without a sign-in where that was accepted (D-443) |

SC-17 needs a test account. The others run in every Campaign, SC-14 and SC-15 at `safe-active` only.

## Rules

- **`Origin` is no free header** (D-399). The scanner marks a request as "from another website"; the request gate passes the mark on, and the transport writes the one value it knows, `https://airverse-canary.example`. No engine and no judge can name another. The mark is refused at `passive`.
- **The log and the evidence say it.** A request that went out this way has `foreign_origin` in its log row, in the evidence of its Finding and in the Console. Its repeat goes out the same way.
- The value of a cookie is never kept: the evidence is its name and the flags that are missing.
- `Access-Control-Allow-Origin: *` is no Finding: a browser lets no script read an answer to a visitor's cookies with it, and public data may be public.
- SC-15 asks only for versions below the one it knows, and only where that one wants a sign-in. What the Rules exclude and names that suggest a change stay out.
- What a cache gives says nothing about the credential: where a stranger gets the answer right after a changed credential did, SC-17 is reported and SC-12 counts as inconclusive. That takes back an honest limit of ticket 55. When the stranger's request is not answered, SC-12 is inconclusive too; when the budget has no room for it, SC-12 is reported as before.
- An answer of an old version is examined like any other: a password in it is a Finding of its own.
- The scanner's guesses do not count as an outage of the target: any page that the target answered with less than a 500 shows that it is up, one that worked before one that refuses.

## Honest limits

- SC-14 matters where people sign in with a cookie that browsers send with the requests of other websites (`SameSite=None`). The scanner cannot see how people sign in; the Finding says so.
- One made-up website is tried. A rule that lets in every address that ends in the name of the company, or `null`, is not found.
- Three requests do not see a rule that holds for one route only, unless that route's plain answer speaks of other websites (`Vary: Origin`, `Access-Control-Allow-Credentials`): those are asked first.
- An old version on another host (`v1.api…`), in a header or in a query is not looked for, nor one that is written otherwise than `v2` in the path (`v1.1`, `/2.0/`, a date).
- Without an account, one object of an old version is reported only when the address names it by its number or identifier: `/v1/me` or `/v1/settings` needs test account A.
- An old version that answers `503` with `Retry-After` ends the Campaign, as any page does: that is the target's word to stay away, and it is kept.
- Whether a cookie is a session is read from its name and the length of its value. A name that no list knows is not reported.
- A cache that keeps answers against what they say is found only where account A's credential has a changed copy (D-394: not with HTTP Basic), and only on those three endpoints.
- SC-17 by its headers reads JSON only, not pages. Data that is the same for everyone who is signed in is reported as well: the scanner knows that strangers do not get it, not that it is personal.
- During an update, a Console from before this slice does not know the four classes: the API and the Console are updated together.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-397 | The next part of the engine is more checks for APIs that host code can prove | `api_config_checks` 0.93, confidence 0.92 |
| D-398 | Four checks; tokens in addresses are left out: the redaction would have to change | `cors_version_cookie_cache` 0.61, confidence 0.53 (`cors_and_version` 0.25) |
| D-399 | A fixed `Origin` under `safe-active`, without a new field in the Rules | `fixed_origin_safe_active` 0.90, confidence 0.88 |
| D-440 | SC-17 is reported for each route shape, ten at most, after the more severe signed-in tests | `each_route_late_capped` 0.79, confidence 0.76 |
| D-441 | SC-14 is asked for on refusals too: what the account opened, then what refuses strangers, then what is open | `refusals_too` 0.71, confidence 0.65. It read "no report where the browser would refuse the read" as contradicted, for every candidate: the text of the Finding now says which cookies it is about |
| D-442 | SC-15 is proven by records with identifiers, or by the names account A gets from the new version | `records` 0.85, confidence 0.82; made stricter for one object by D-445 |
| D-443 | Order of the test of a changed credential: account A again, the changed copy, then without a sign-in only where the copy was accepted | `a_changed_stranger` 0.54, **confidence 0.45, low**; the other order (`a_stranger_changed`, one request more) had 0.27. Followed: both tell a cache from a credential that nobody checks, and this one sends less |
| D-444 | Session cookies: a Finding lists those of its answer; another answer is reported only for a new name; five at most | `by_cookie_name` 0.94, confidence 0.93 |
| D-445 | One object of an old version is a proof where the address names it, or where account A gets the same names, as full, from the new version; lists stay as in D-442 | `named_or_like_a` 0.75, confidence 0.70 |

## Acceptance criteria

- [x] Against the reference API, with and without accounts, over the public routes: every seeded weakness is found and confirmed, no trap is reported or requested, the repaired API gives no Finding.
- [x] What reached the target with an `Origin` is what the log marks, at most four requests, and always the made-up website.
- [x] A Campaign at `passive` sends none of these requests; Rules that exclude an old version are kept.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected, with a test for each written before the correction.

## The independent review

Twelve findings, all reproduced by the reviewer against the real gate, all confirmed and corrected.

| | Severity | What was wrong | Now |
|---|---|---|---|
| 1 | high | On an API that is wholly behind a sign-in, a few guessed old addresses that answer 502 ended the Campaign as `target_unhealthy` | A page that refuses shows that the target is up; a version that failed is not asked again |
| 2 | high | SC-15 took any identifier for a record: a retirement note with a correlation id, a guest's empty cart | D-445 |
| 3 | medium | SC-15 reported an old address that the API description declares open | Left out, and not requested as a guess |
| 4 | medium | The control of SC-15 lay under the version, not beside the address: a page system that answers every name was reported | The last part of the address is replaced |
| 5 | medium | SC-12 was lost when the budget ended before the request without a sign-in, and reported when that request got no answer | Reported unverified; inconclusive |
| 6 | medium | SC-16 named `logged_in=no`, `session_expires` and the like, and hid the real cookie, because it was reported once for the host | Whole words, a value of 12 characters, D-444 |
| 7 | medium | SC-16 was silent about pages whose body cannot be read, and the check counted as clean | Read from the headers, whatever the body is |
| 8 | medium | SC-14 preferred pages with another first path part to routes that speak of other websites | Kind by kind |
| 9 | medium | SC-17 by a request came long after account A's: a cache that keeps an answer for a minute was missed | D-443 |
| 10 | low | The evidence of SC-16 was empty for `wordpress_logged_in_<hash>` | The random part of a name is written as `*` |
| 11 | low | The report said that answers "are no plain text" where an answer was missing | The sentence names both reasons |
| 12 | low | SC-17 asked for `public` where only `Authorization` needs it; JSON only was not stated | Corrected; stated above |

## Jev on the finished change

- `jev_verify`, thirteen claims with the tests as evidence: all verified, twelve of them with a confidence of 0.83 or more; that only the transport writes the `Origin` has 0.76.
- `jev_review`, four parts of the diff: `escalate` each time, for low confidence and not for a fault it names. Composite 0.48 to 0.69, lowest for `scan-host.ts`, so the change in it was read once more. That found one fault: a session cookie that came first from an address which already had a Finding of this class was never named. Corrected test first.
- `jev_gate` on a part of the diff: `escalate`, composite 0.51. Three of its four claims were "unsupported" by what it was given; two of them were verified with their tests as evidence, and the third, that the four checks report only with their proof, is what those thirteen claims say one by one.

## Left for later slices

Endings of a company's name and `null` as another website; old versions on another host or in a header; the records of one account by counting; deeper tests of the database; the AI model as the second step.
