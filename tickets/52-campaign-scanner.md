# 52. The scanner: a Campaign that finds the target's endpoints and tests them

**Status:** built and reviewed, 2026-12-24. Plan: [plans/2026-12-24-slice-52-campaign-scanner.md](../plans/2026-12-24-slice-52-campaign-scanner.md). Decisions D-380 to D-386.

## What was wrong

A Campaign ran the scripted stand-in: six fixed probes written for the reference target. Against any other system they ask for paths that do not exist there. A Campaign against a real API sent six requests in six seconds, got four times 404, and reported nothing. The report says itself that this is not a penetration test.

The AI engine (slice 15b) is built and stays off until its evaluation passes and a provider key is there.

## What to build

An engine that needs no AI and no key: **the scanner**.

1. **It learns the endpoints of the target.** From links, redirects, `robots.txt`, `sitemap.xml`, an API description (OpenAPI 3 or Swagger 2, JSON or YAML) at its usual places, paths in scripts and in JSON answers. And from **a list the person gives** when they launch the Campaign: one path on a line, or a pasted API description. An API that publishes nothing about itself can be tested only with that list.
2. **It tests each endpoint** it learned: one plain request, then test values where the endpoint takes any.
3. **It reports only what the API's own code verified** in a response, and sends the request once more before it calls a Finding confirmed.
4. **It says what it covered**: endpoints found, tested and not tested, and why not.

The stand-in stays for tests of the pipeline and can be selected (`AR_PROVE_ENGINE=stand-in`). The scanner is the default. `AR_PROVE_ENGINE=model` selects the AI engine as before.

## What it looks for

The seven classes that host code already verifies for the AI engine (MF-01 to MF-07), and these:

| | Class | Severity | What has to be true |
|---|---|---|---|
| SC-01 | Declared sign-in not enforced | high | The API description says that the endpoint needs a sign-in; it answered a request without one with 2xx and JSON that does not refuse |
| SC-02 | Records readable by counting | medium | Two neighbouring numbers in the path gave two different records of the same shape, without a sign-in, and a number no record should have gave none |
| SC-03 | Secret field in an open response | high | A JSON answer to a request without a sign-in holds a field named as a secret (password, API key, private key and the like) with a value that is not masked |
| SC-04 | Personal data in an open response | high | A JSON answer to a request without a sign-in holds the email addresses of at least two people in email fields |
| SC-05 | Database error after a quote | high | A quote in a query value brings a database's error text; the same request with a plain value does not |
| SC-06 | Server error on an unexpected value | low | An unexpected value brings a 5xx; the same request with a plain value does not |
| SC-07 | Page for operators exposed | medium | Metrics, environment, debug or status page, recognised by the shape of its content |
| SC-08 | API description is public | low | An OpenAPI or Swagger document answers without a sign-in |
| SC-09 | GraphQL schema is public | low | GraphQL introspection answers without a sign-in |
| SC-10 | No Strict-Transport-Security | low | A 2xx answer over HTTPS without the header |

Of a secret, an address or an operators' page no value is stored: the evidence names the field at most.

## What does not change

- Proof of ownership, the signed Rules of Engagement, scope, excluded paths, the window, the kill switches, the stop, three Campaigns for a target in 24 hours.
- The request gate sends every request: GET and HEAD only, one address, one request a second and one at a time, no body, no cookie, no credential, no header of an engine's choosing.
- `passive`: only `/`, `robots.txt`, `sitemap.xml`, what the target shows and what the person listed. No guessed path, no test value.
- Query strings only where the signed Rules allow them (`queries`), a link's own query included (D-386).
- An address whose name suggests that it changes something (`logout`, `delete`, `shutdown`, `heapdump` …) is not requested, not even with GET. It is counted as not tested.

## Limits

180 requests, 15 minutes, 4 MB read (512 KB of one API description or script, 64 KB of anything else). A 429, a 503 with `Retry-After` and five failures in a row end the Campaign, as before.

## Honest limits

- It is an automated scanner. It does not reason about an application's logic, and it is not a penetration test by a person.
- It tests without a sign-in. What only a signed-in user can reach is seen at most as "asks for a sign-in". Test accounts are a later slice.
- It sends GET and HEAD. Operations that write are counted from the API description and not tested.
- No request carries an `Origin` header, so CORS rules are not tested.
- Paths with characters that the gate does not send (percent-encoding, `:`, `@`) are not tested.

## Acceptance criteria

- [x] Against a reference API with an API description, seeded weaknesses and traps: every seeded weakness is found and confirmed, no trap is requested, and the same API without the weaknesses gives no Finding above low.
- [x] Against an API that answers 404 for everything it does not have and publishes no description, with a list from the person: the listed endpoints are tested.
- [x] A site that answers every path with the same page gives no Finding for a private file, an operators' page or an endpoint.
- [x] `passive` sends no guess and no test value; Rules without `queries` send no query string of ours; excluded paths are never requested.
- [x] The budgets end the test and not the Campaign: it completes and says what was not tested.
- [x] The database refuses a Finding whose words are not the class table's.
- [x] A Campaign queued with one engine runs with that engine, whatever is selected now.
- [x] The Console names the engine, shows its limits before the phrase is typed, takes the list, and shows what was covered.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-380 | First an engine of rules, then the AI model on top of what it finds | `rules_first_then_model` 1.00, confidence 1.00 |
| D-381 | The scanner is code of the API process, without a child process: it runs no code it was not given, and the host would have to read the links itself anyway | `host_code` 0.98, confidence 0.98 |
| D-382 | The scanner is the default engine; the stand-in only when selected; a Campaign runs by the engine it was created with | `scanner_default` 0.95, confidence 0.94 |
| D-383 | 180 requests in 15 minutes, still one a second | First asked: no option, confidence 0.17. Asked again with the count of what a typical API needs (about 150): `r180` 0.93, confidence 0.92 |
| D-384 | The list of endpoints from the person is part of this slice | `same_slice` 0.98, confidence 0.98 |
| D-385 | The seven shared classes keep their ids and texts; new classes get their own; the AI model's list stays at twelve | `extend_shared` 0.75, confidence 0.70 |
| D-386 | Under Rules that do not allow query strings the scanner sends none at all, as the AI engine: of a link with a query only the path is requested | `no_query_at_all` 0.99, confidence 0.99 |

## Decided while building

- **The creator's list is tested before the scanner looks for an API description.** A description that is read later still counts: that an endpoint needs a sign-in is judged on the answer that is held.
- **A page that works is asked for again** after three failures in a row. Five in a row end a Campaign as `target_unhealthy`; three broken endpoints beside each other are not a system that is down.
- **A list gives real numbers.** The parameters of a path in a description or a list become `1`. When a list endpoint answers, the identifier of its first record that the Rules do not exclude takes that place; an address that the creator listed stays, and the real one comes beside it. `passive` does neither. A list for which no address of one record is known gets one guess.
- **One shape is one endpoint.** `/orders/1` and `/orders/2` are requested, `/orders/3` is not. What the person listed is taken as it is.
- **An API description is read from the body as it came**, by host code that keeps paths, names of parameters and whether a sign-in is declared. Everything else is learned from redacted text — the body, a redirect's address, the paths in a JSON body — so a path with a token in it is never requested or logged.
- **A Finding is told once** for a class and a shape of path, and once in a Campaign for what is true of the whole host (headers, server version, HSTS). At most 50 are kept; more are counted and do not fail the Campaign. One that could not be stored does.
- **A list with a line that cannot be used is refused in the Console**, so that a mistyped path is not left out unseen. Of an API description what can be requested is taken.

## Left for later slices

Test accounts and a sign-in, CORS, true and false conditions and time in database tests, the AI model on top of what the scanner finds (D-380), and more kinds of check.

## Evidence

- `tests/e2e/campaign-scanner.http.test.ts`: Campaigns through the public routes, the runner, the gate and TLS against the reference API of `apps/range/src/api.ts`. All 17 seeded weaknesses found and confirmed, nothing else reported, no trap requested, nothing changed on the target; a list on an API that describes nothing; a stop; `passive`; a target that does not answer. It runs in the Linux job of the CI: the scanner needs no sandbox.
- `apps/api/test/campaign-scan-host.test.ts`: the same API repaired gives no Finding; budgets, time and bytes; a target that is down; one page for every path; addresses that change something.
- `tests/e2e/campaigns.e2e.ts`, in a browser: the list in the form, refused at its field and kept, and stored with the Campaign. It found that the Console's API client dropped the list.

## Independent review, 2026-12-24

One reviewer who had not seen the code being written; every finding came with its input and its output. All were fixed, each with a test that failed first (`campaign-scan-review.test.ts`, `campaign-scan-cost.test.ts`, `campaign-body-facts.test.ts`, `api-description.test.ts`, `campaign-scan.test.ts`, `campaign-scanner-db.test.ts`, Console tests).

| Severity | What | Now |
|---|---|---|
| critical | An API description of 64 KB whose paths share one entry held the process of the API for up to two minutes: no other request, no stop, no kill switch | What paths share is read once. The work on one answer of 512 KB stays under half a second, with a test (bound 1.5 s) |
| high | The same with a page of open forms (21 s) and an object with thousands of fields called password | Forms end at the next form; fields, forms and calls of a script are capped |
| high | Links whose query value says that they change something were requested (`?r=user/delete`), and paths such as `/sign_out` (medium) | Every word of a segment, a name and a value counts, two words beside each other and glued ones too |
| high | Paths with a token out of a JSON body or a redirect were requested and logged | Redacted first, as the rest |
| high | A declared sign-in was not judged when the endpoint was listed or linked before | Judged on the answer that is held, for every address of the shape |
| medium | Refusals with status 200 taken for data; translations taken for passwords; no HSTS on a 404 reported | More ways to say no are known; a word alone counts only in a record; only a page that exists |
| medium | A large page for every path used up the bytes before the list was tested; answers that cannot be read counted as clean checks | Guesses are read at 64 KB; the list goes first; such checks are inconclusive and the coverage counts the answers |
| medium | YAML in flow style lost the declared sign-in; `passive` asked for made-up identifiers | Flow collections, anchors and aliases are read; `passive` counts these addresses as not tested |
| low | Guesses counted as endpoints; a sign-in on another host; an error of a target that went down; an identifier that leads to an excluded path; what a list leaves out was not said; coverage writable before the end | Fixed as each says |

Not changed: the packaged deployment (`deploy/compose.yml`) does not pass `AR_PROVE_ENGINE`; it runs the scanner.

**Jev on the finished change.** `jev_review`, in five calls by area: *escalate* each time (composite 0.67 to 0.72, safe to apply 0.27 to 0.54), for low confidence only, mostly on `test_gap`: the source was sent without the test files, which are larger than one call takes. No rubric scored a file as wrong and no defect was named. Nine completion claims against the tests: `jev_gate` verified eight (0.26 to 0.97) and called the processing cost unsupported (0.42), because the diff in that call left out the reader; `jev_verify` with the cost run verified it (0.83). In the same way `jev_verify` called two claims unsupported whose tests are in a file that was not in that call; the gate, which had the names of all tests, verified both (0.97 and 0.53).
