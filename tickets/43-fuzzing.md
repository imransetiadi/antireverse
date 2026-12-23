# 43. Hostile input is made up by the thousand, and nothing gives way

**Status:** built 2026-12-23, D-297 to D-299.

**Goal:** what an attacker writes is read right. QASUITE.md §7 has promised since the beginning that the parsers are "fuzzed continuously", and gate G3 names fuzzing. Nothing did it: every test held the inputs that its author had thought of. Shield is in front of the application, so a request that it reads in another way than the application does is a way past it; the API answers strangers.

**What it found.** Five defects, three by the fuzzer and two by the review of it, each reproduced, corrected and held by a test that failed before:

| Defect | Found by | Correction |
|---|---|---|
| A virtual patch about the value of one query parameter was passed by: `?a[]=x` and `?a[0]=x` are the parameter `a` for an application with the extended query parser (`qs`), and Shield looked for the name `a` only. Also `?a=x]=1`, whose value it read as `1`. No patch of the catalog has such a condition today; the contract allows it. | An application behind an enforcing Shield, asked whether it saw what the Policy forbids (after 1,456 inputs) | A condition about `a` reads every field that an application finds under `a`: the name is followed as qs follows it, and the value behind the first `=` counts as well (Shield and the protocol's own matcher) |
| A body of thirty bytes made the API answer 500 on 31 of the 54 routes that take one, three of them open to anybody: `{"name":{"length":{"toString":null}}}`. zod 4.6.7, the newest, compares the length of a text without asking what the length is, and throws. Every 500 counts against the availability objective and its alarm. | The token verifier, which promises never to throw | `readWith` in place of `safeParse`: such a value does not fit (400), and the request's log line says ` schema=TypeError`, since a mistake in a schema of ours would look the same |
| A body nested thousands of levels deep made the API answer 500: whatever reads it level by level overflows the stack (a size check of a Build registration, the schema of a logic file from about 1,500 levels). Needs an admin key. | The property about all routes | A body that nests more than 100 levels is refused with a 400 that says so, in the common reader (`limitBody`). The Clone Beacon has a reader of its own, whose schema ignores what it does not know |
| Any patch about a name or a value in the query, or a name in a form, was passed by when the bracket before the `=` is written `%5D`: `?x=1[constructor%5D=1`. qs since 6.12.2 undoes that escape before it looks for `]=`; Shield looked for the bracket as it is written. **Patches of the catalog have such conditions.** | The independent review; a property of its own finds it now | A field is read in every way that a parser splits it: at `]=` with the bracket written either way, at the bracket as it is written (older qs), and at the first `=` |
| A name with NUL or half of a character in it made the API answer 500 (`{"name":"a\u0000b"}` for an Organization; half of a pair for a key): the schema let through what the database refuses. An App's name already had the right rule. | The independent review: the fuzzer's texts held such characters too seldom, which is corrected | One rule for the names of an Organization, an App, a key and a passkey (`nameText`) |

**What was built**

1. The project `fuzz` (`tests/e2e/fuzz`), with fast-check 4.11.1 (MIT, a development dependency only). Input is made of the parsers' own words, bent a little: random characters never get past the first check.
   - `shield-requests.test.ts`: requests as bytes on the wire to an Express application with everything of Shield switched on. A Shield that observes changes no answer, makes no error of its own and sends only Events that the API's schema takes. Behind a Shield that enforces, the application never sees what the Policy names, by what the application itself read (4 Rules and 10 patches).
   - `twins.test.ts`: what Shield and the protocol each read by their own code gives the same: addresses and ranges (also held against Node's own reading), object paths, attestation tokens, signatures, patches, and every Policy bundle that the schema allows.
   - A property about the query: whatever Express reads in a field, with its simple and with its extended parser, a condition about that field finds.
   - `api.test.ts`: the routes of the API, taken from the application itself, so that a new one is in it the day it is added. Six are left out (see the limits). First each value that once was trouble, in each place of each body; then bodies with one part changed, others' ids, headers, queries, and the credentials that the API gives out. Never a 500, and every refusal is a problem document. Two in five requests do what they ask.
   - `slow.test.ts`: long text that repeats itself, to Shield's patches (15 KB of head, 100 KB of body) and to each text of each body of the API (60 KB). Each under 250 ms; the slowest took 15 ms.
2. On a pull request each property tries a fixed number of inputs from a fixed seed (30 seconds together, in "Tests (Linux)"), so that no pull request fails by chance.
3. `.github/workflows/fuzz.yml` runs them every night at 01:41 in Jakarta with a new seed, three minutes for each property. A failure names the seed, the path and the smallest input.

**Decisions (Jev)**

- The slice: `fuzzing` 0.96 (confidence 0.96), over the compatibility matrix (0.03) and a chaos subset (0.01).
- How: `library_and_oracles` 1.0 (1.0): a library, and questions that have an answer, over random input for each parser that only must not crash.
- The library's version: 4.11.1, 0.67 (0.60), over 5.0.1 (0.15), a new major version.
- Names in brackets: `base_name` 0.93 (0.92), over writing the gap down (0.05).
- What zod throws: `catch_in_one_place` 1.0 (1.0).
- Deep nesting: `bound_in_reader` 0.91 (0.89).

**Honest limits**

- Random input shows that something is there, never that nothing is. What the makers of the input do not think of is not tried. It is not guided by coverage.
- Not fuzzed: sign-out, session rotation, the three routes about deleting an Organization (they end the service that the other requests need) and the event stream; the reading of a customer's own bundle and lockfile (Harden; the customer's code is not hostile to the customer), Guard in a browser, the Console, SMTP and DNS answers, the archive of advisories (`zip.ts`, which has its own hostile archives), and the engine of a Campaign.
- The application behind Shield is Express 5 with its own parsers. Another framework may read a request in another way.
- The property about the API looks at the answer, not at who may see what: the tenant and role matrices do that.
- With the simple query parser (the default of Express 5) `a[]` is a name of its own. A patch about `a` now counts it too: a request is refused that such an application would not have read as `a`, when its value also matches the exploit (for the operator `present`: whatever its value).
- The ids that the service makes are new in every run, so the property about the API repeats itself with the same seed almost, not exactly: a few requests in thousands get another answer.
- The release gate does not read the night's result.
- Customers get the corrections in Shield with its next release.
