# 63. Tokens that anyone can write

**Status:** done, 2026-12-24. Decisions D-510 to D-517. Slices 52, 55, 57 to 60 and 62 are the engine this extends. (61 and 64 are other pieces of work.)

## What is missing

Most APIs sign people in with a JSON Web Token: it says who the user is, and a signature proves that the API wrote it. Two faults let anyone write one, for any user:

- the API accepts a token that says it has no signature (`"alg": "none"`), or one whose signature was taken away;
- the API signs with a secret that everyone can look up: the one from a tutorial, from the documentation of a library, or `secret`.

Today a changed copy of the token is tried (SC-12, D-394): it finds an API that does not look at the signature at all. It finds neither of these two.

## What it builds

| Class | Severity | Proof |
|---|---|---|
| SC-23 Token without a signature accepted | high | An endpoint that refuses strangers gave the same data as to account A for a token without a signature, three times. It refused the changed copy of A's token early in the Campaign, and twice in between |
| SC-24 Token signed with a well-known secret | high | The signature of A's own token was made with a well-known secret. A token that Airverse signed with it was given the same data as A's, three times, and the changed copy was refused as above |

- **What is tried** (D-510): the token that a well-known secret signs first, then three without a signature (`none`, `nOnE`, and A's own header with an empty signature); of the three it ends with the first that is accepted. About 160 well-known secrets are compared with A's token in memory, which sends nothing; only when one fits, a token signed with it is sent.
- **What the tokens say** (D-511): exactly what A's token says, byte for byte. Only the header and the signature differ. Whoever accepts one signs in the test account and nobody else.
- **Two classes** (D-512): one is corrected in the settings of the library, the other with a new secret.
- **Where** (D-513): on one endpoint that refused the changed copy, and where A gets the same from one request to the next. An endpoint that answers the changed copy with an error 500 is taken only when no other refuses it, and 502, 503 and 504 are no refusal.
- **When** (D-515): after every other test. A target that locks the account, or that ends the Campaign with 429, after a few bad tokens costs no other test its turn.
- **How sure** (D-516): accepted three times, with the changed copy refused in between, twice. A cache that other visitors fill for a second answers now and then, and made one of five such Campaigns report a false Finding before.
- **From where the requests come** (D-517, in place of D-514): 8 of the 800 requests are left for them, 13 where a well-known secret signs. Only where account A has such a token and an endpoint refused the changed copy. A report keeps a place for each of the two, as for every class that is tested late (D-506).
- **When a check is clean:** every token was refused, each with an answer that is no failure, account A was still accepted right after, and no other value was changed with the token. Everything else is inconclusive. Where no endpoint refuses the changed copy nothing is tried and the two checks are skipped: SC-12 says so already.
- **Which credentials:** a token in any header, with or without `Bearer`, or in a cookie. In a cookie header every other value that may be a session is changed, as in the changed copy: an accepted token then is one, and a refusal says nothing. A token of A's that is unsigned itself is tried with one space more in its header, so that it is none that the target gave out.
- **Not kept:** neither a token nor the secret is in the Finding, the log or an answer. The log says for each request what kind of token it carried. The made-up tokens are masked in what the target answers, like the credentials; so is the well-known secret, from twelve characters on (a shorter one is a word that stands in many answers).
- The checks count as run only for a JSON Web Token, SC-24 only for one that is signed with a shared secret (HS256, HS384, HS512). At intensity `passive` nothing is tried, as with the changed copy.

## Decisions by Jev

| Question | Pick | Probability, confidence |
|---|---|---|
| Next slice | `tokens` | 0.54, **0.46** (`records_of_one_account` 0.40) |
| Which ways of making up a token (D-510) | `unsigned_and_known_secrets` | 0.69, 0.63 |
| What the token says (D-511) | `exactly_what_a_says` | 0.78, 0.73 |
| How many classes (D-512) | `two_classes` | 0.69, 0.61 (asked first without saying that one class cannot tell which fault it was: `one_class` 0.49, 0.36) |
| Where (D-513) | `after_changed_on_one_endpoint` | 0.56, **0.47** |
| From where the requests come, with three ways built and measured (D-514) | `none` | 0.52, **0.42** (`from_the_kept_requests` 0.31, the other two 0.02 each) |
| After the review: when (D-515) | `last_of_all` | 0.54, **0.45** (`early_with_valid_between` 0.32) |
| After the review: how often a token has to be accepted (D-516) | `accepted_three_times` | 0.53, **0.44** (`accepted_twice` 0.19) |
| Whether requests are set aside for tokens that come last (D-517) | `set_aside` | 0.55, **0.46** (`none` 0.32, `none_set_aside` 0.04) |

All low ones were followed. For D-514 Jev would have none of the three; the best of them was built first and is gone with D-515, which is the fourth way.

## Measured

800 models of an API, 10 to 400 endpoints, with one or two test accounts, against the version before: a fifth each checks tokens well, accepts unsigned ones, signs with a well-known secret, does both, or uses no such token.

- Both weaknesses are found in every model that has them, and in no other.
- 4 of 640 models with such a token lose the only Finding of another class: one size (150 endpoints, two accounts), where the very last requests had found an SQL injection. 4 reports, all of APIs that check tokens well, have fewer Findings, and none has more that stay unverified.
- Without requests set aside no class is lost, and 150 of the 480 models that have a weakness keep it unseen, because the other tests use all 800 requests.

## Not in this slice

A token that brings its own key (`jwk`, `jku`, `x5u`), a token signed with the public key as if it were a shared secret, a `kid` that names a file, tokens that have ended, claims of another user or another audience, encrypted tokens, secrets that are weak but stand on no list.

A cookie header in which the target wants both a session and a token: the two checks stay inconclusive. The changed copy of SC-12 is still reported after one acceptance and one repeat, so the short cache above can give that class a false Finding (reproduced by the review, also in the version before): one for a later slice.

## Independent review

Eleven findings, one of them heavy; its scripts were run again after the corrections.

| # | Finding | Correction |
|---|---|---|
| 1 | High. Up to five bad tokens in a row, early: a target that answers 429 after three to five, or locks the account, lost everything that was tested later | They come last, the valid one first (D-515) |
| 2 | A cache of one second that other visitors fill: a false SC-23 in 67 to 98 of 400 Campaigns | Three times (D-516): 0, 2 and 4 of 400 are left, with the cache filled in one, two and four of ten seconds |
| 3 | "Clean" on an endpoint whose answers change with every request, though the tokens were accepted | A is asked first; an endpoint that is not steady is passed over |
| 4 | A token of A's that is unsigned itself was not taken for a token | It is, with one space more in its header |
| 5 | "Clean" where a session in another cookie was the reason for the refusal | Inconclusive |
| 6 | 502, 503 and 504 counted as a refusal | Undecided; for the changed copy of SC-12 too |
| 7 | A 503 to the second changed copy counted as "refused again" | Undecided |
| 8 | "Clean" though A's token had ended in the meantime | A is asked once more at the end |
| 9 | The report said that answers were missing where SC-12 had made the tokens needless | The checks are skipped; the sentence names answers that cannot be compared |
| 10 | The well-known secret in the excerpt of a stack trace | Masked from twelve characters on |
| 11 | Documents: what the tokens cost other tests; the decision log | Corrected |

The corrections had no second reviewer. 33 changes that break the corrected code on purpose each turn at least one test red; seven did not at first, and got tests.

**Jev at the end:** `jev_verify` doubted two of six claims at first (confidence 0.26 to 0.34: the three kinds of API without a Finding, and what is kept of a token). Asked again one by one, after two tests were made stronger, it finds all seven supported (0.60 to 0.96). `jev_review` and `jev_gate` say `escalate`, as in the slices before, for low confidence and without naming a defect (`safe_to_apply` 0.17 to 0.40). The owner is told.

## Acceptance criteria

- [x] Both are found and confirmed in the reference API, and in a model with the token in a cookie.
- [x] No Finding for an API that refuses all of them, for one that answers any token as a guest, for a cache that ignores the credential, for one that does not look at the signature (SC-12 only).
- [x] No token and no secret in a Finding, the log, or an answer that repeats it.
- [x] The tokens say what A's token says and nothing else; never more than four kinds, on one endpoint, and none at `passive`.
- [x] Against the version before the tokens cost other tests at most the last 13 of 800 requests, and nothing on an API that needs fewer; what that loses on 800 models is written above.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.
