# 36. A decoy key is recognised wherever it is tried

**Status:** built 2026-12-22, D-290.

**Goal:** somebody finds the decoy key in a customer's bundle and tries it against the API. Shield sees that in three places only: `Authorization: Bearer`, the header `x-api-key` and the query parameter `api_key`. A key tried in a cookie, in the body or under any other name goes unseen. In the replay the pack "Canary use" finds 71.4 %.

**What to build**

1. The decoy key counts as used when it is the **whole value** of a header, a query parameter, a cookie or a field of the body, whatever its name; also as the credential after any scheme in `Authorization`, and as the user name or password of `Basic`.
2. A longer text that contains the key does not count. The key stands in the source of a public bundle, and honest requests carry source: an error report with the lines around the error, a post with a snippet, an upload.
3. The body is read from `request.body` when the response closes, as the customer's own parser left it. No setup, no parser hook.
4. The replay gets the new places as attacks, and sessions that quote the bundle as benign traffic (corpus version 6).

**Decisions (Jev)**

- The slice: `canary_everywhere` 0.72 (confidence 0.68), over replays and slow probing (0.10), exploit false alarms (0.04), scraping (0.02) and fake accounts (0).
- What counts: `whole_value_any_name` 0.97 (0.96), over a text search, a list of names, and only the two places that the replay misses.
- Where the body is read: `parsed_body_at_close` 0.67 (0.60), over raw bytes in `shield.verifyBody` (0), and both (0.30).
- After the review, how the looking is bounded: `declared_small_only` 0.73 (0.68), over a switch that turns the looking off when it takes long (0.17), counting the bytes of the socket (0.03), and documents only (0.01).
- After the review, near misses (white space or quotes around the key, `X-Authorization`, `Token token="…"`, a header sent twice): `everything_listed` 0.53, but with confidence **0.45**. Not built: the rule stays as decided above, and the owner is asked.

**Rules for looking at the body:** no code of the application runs (own data properties of plain objects and arrays, never a getter or a Proxy), nothing is changed, at most 1,000 values are looked at, those near the top first, and only in a body that declares its size, at most 100 KB (what Express' parsers take by default), and is not compressed.

**Honest limits**

- A key in the path, or inside a longer value (`{"auth":"Bearer ak_live_…"}`), is not seen.
- A body that no parser put on `request.body` is not seen: a stream, a raw `Buffer`, plain `node:http`. Neither is a field that the application removed from it before it answered.
- Beyond 1,000 values, or 100 KB, a body is not read. Neither is one sent in chunks or compressed: nobody knows its size, and listing the names of a very large object can take longer than parsing it.
- An application that itself puts a very large plain object on `request.body` pays for the listing of its names, about 45 ms for 200,000 names, on requests with a small body.
- When Shield itself refuses a request, the parser behind it never ran, so a key in that body is not seen. Its headers, cookies and query are.
- White space or quotes around the key, `X-Authorization: Bearer …`, `Token token="…"` and a header sent twice (Node joins the two) do not count.
- Somebody who finds the key and types it into the application's own search field uses it as a whole value: that counts, and is a false alarm if nothing else follows.
- Shield observes. The request is answered as before.

**Result** (baseline of 2026-12-22, corpus version 6)

| Canary use | Before | Now |
|---|---|---|
| Found | 71.4 % (version 5) | 100 % (44 of 44; new: `Basic`, `x-auth-token`, another query parameter, a form field) |
| Benign flagged | 0 of 1,500 | 0 of 1,600 (new: 60 error reports and 40 posts that quote the planted line) |

No other pack changed. On arrival the look costs 0.1 to 0.7 µs. In the overhead bench a request with 50 Rules and 100 Canaries takes 30 to 49 µs (p99). When the response closes, a small form costs 1 µs, and the worst body of 100 KB (7,500 numeric names) 1.4 ms (median).

**Independent review (2026-12-22):** no high finding, one medium, four low, all reproduced. Fixed test-first: a large body sent in chunks held the event loop 737 ms instead of 174 ms (now 171 against 168 ms, the reviewer's own script), and a test title promised that a key is seen when Shield refuses the request. The other three are in the documents above. Of the reviewer's 41 deliberate faults in the code, 18 went unnoticed by the tests of this file; now 4 do, which change only the speed or cannot happen over HTTP.

**Jev on the diff:** gate *escalate* and review *review*, for low confidence (composite 0.74 and 0.78, lowest safe to apply 0.46 for `canary.ts`); no defect named. The five claims verified (0.80 to 1.0).
