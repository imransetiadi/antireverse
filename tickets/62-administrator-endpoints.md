# 62. Endpoints for administrators

**Status:** in progress, 2026-12-24. Decisions D-500 to D-509. Slices 52, 55 and 57 to 60 are the engine this extends. (61 is another piece of work.)

## What is missing

An API that asks everybody to sign in, and then gives `/v1/admin/users` to every user, has one of the most common weaknesses of APIs (OWASP API5:2023, broken function level authorization). The scanner opens such an endpoint as test account A like any other, and says nothing.

## What it builds

| Class | Severity | Proof |
|---|---|---|
| SC-22 Endpoint for administrators readable | high | The address or the API's own description says that it is for administrators. It gave JSON with data to a request without a sign-in, or to test account A. A made-up address beside it did not |

- **What is for administrators** (D-500): a whole segment of the path is `admin`, `administrator`, `administration`, `superadmin`, `sysadmin`, `superuser`, `backoffice` or another spelling of these; or the description says so with a tag (`Admin`) or a scope that every way to sign in asks for (`admin:read`). As the last segment the word counts only right after the start of the API: `/v1/admin`, not `/v1/users/admin`, which may be a person or a role.
- **Addresses that nobody told** (D-501, D-508): under the two starts that most known endpoints share (`/api/v1`), `admin/users` and `admin/<name>` for the first three collections known there. Not `admin` itself: where names of people stand, it is one of them. Asked for as account A too where they refuse strangers, also on an API that refuses every address.
- **When it is reported** (D-502): to anybody, or to account A. Not where A's own profile (`/me`) names an administrator's role: the report says then that this was not tested. Not for the page about oneself (`/admin/me`), the state of the system (`/admin/health`), the sign-in (`/admin/login`) or a list without a record. Not a second time where SC-01 says it already.
- **When it runs** (D-505): after every older test, from the twelve requests that are kept for repeats all along. Judging takes one control request for neighbours together, and one repeat for each Finding. The guesses come last of all, with what is left. So that an API with more endpoints than the account is asked for has its administrator endpoints judged, at most ten known ones are asked for as account A before the others, once its credential has worked. Before them come up to five pages about oneself.
- **A place in the report** (D-506, D-507): a Campaign keeps fifty Findings. The five classes that are tested last (SC-18 to SC-22) each have a place until their turn is over. Only a class that has a Finding already leaves these places free; up to five of its Findings wait, and are stored when a place is not used.
- **Unknown stays unknown:** the check is inconclusive where the made-up address beside it fails or cannot be read, where a known endpoint was not asked for as account A, and where A is an administrator.
- **How many** (D-504): ten in a Campaign, far apart. The text says that others may do the same.
- The form asks for ordinary accounts now, not only for two of one role.

## Decisions by Jev

| Question | Pick | Probability, confidence |
|---|---|---|
| Next slice | `administrator_endpoints` | 0.82, 0.79 |
| What is for administrators (D-500) | `path_words_and_description` | 1.00, 1.00 |
| Which addresses nobody told (D-501) | `two_and_known_collections` | 0.46, **0.35** (`two_per_base` 0.43) |
| When it is reported (D-502) | `data_to_anyone_or_a` | 0.78, 0.74 |
| When it runs (D-503) | `known_early_guesses_last` | 0.51, **0.41**; its first half is replaced by D-505 |
| How many (D-504) | `ten` | 0.79, 0.75 |
| When known endpoints are judged, with three orders built and measured (D-505) | `end_ten_asked_first` | 0.84, 0.81 (asked before the measurement: `none` 0.40, 0.28) |
| One class fills the fifty places of the report (D-506) | `one_place_for_each_late_class` | 0.84, 0.81 (asked first with a simpler choice, five places for any class without a Finding: `none` 0.41, 0.29) |
| How the kept places are given out, after the review (D-507) | `first_of_a_class_always_and_give_back` | 0.48, **0.38** (without giving back 0.43) |
| Whether `admin` itself is guessed, after the review (D-508) | `drop_the_bare_guess` | 0.49, **0.39** (with two controls 0.45) |
| Whether a scope of the whole document counts (D-509) | `ask_user` | 0.50, **0.37** (`investigate` 0.26, `root_too` 0.12, `operation_only_and_say_so` 0.10) |

The low ones of D-501, D-507 and D-508 were followed. For D-509 Jev would ask the owner: the code stays as it was, the operation only, because the other way reports every endpoint of an API for one general line; the README says it now, and the owner is told.

## Measured

360 models of an API, 10 to 400 endpoints, with none, one or two test accounts, half of them with up to twelve open administrator endpoints, against the version before:

- Judged early (D-503), an API of 80 to 100 endpoints with two accounts lost all four or five of its database Findings.
- As built, an open administrator endpoint is found in every model that has a test account, up to 400 endpoints.
- No class of Finding is lost in any model, and no report has fewer Findings than before. In 37 models one class has one or two Findings less, because the fifty places or the requests went to a class that had none: an administrator endpoint, a database query found by conditions, a changed credential.

240 more models by the reviewer, of other shapes (tags of a description, endpoints that refuse with 401, 403 or 404, pages for people, old versions): the same but for six of 120 endpoints, where one Finding of a class that has more gives its place in the same way.

## Independent review

One reviewer, who had not worked on the slice, reproduced eleven findings. All are corrected, each with a test that failed first; the corrections were read by nobody else, but the reviewer's own scripts were run again.

| Finding | Weight | Correction |
|---|---|---|
| An API that refuses A at ten administrator endpoints lost everything that is tested behind the sign-in: they were asked for first, and A was taken for invalid | high | They come first only once the credential has worked |
| A description in YAML of 12 KB, whose operations share one large `security` list by an alias, blocked the process for 6 seconds, one of 41 KB for two minutes | high | Each list is read once, and at most 20 000 texts of a document |
| The five kept places took the first Finding of an older class, and stayed empty where the late classes found nothing | high | D-507 |
| Account A is an administrator and was not recognised: its profile came too late in a large API, or says so in another form | medium | Pages about oneself come first; seven more forms |
| `MedicationAdministration`, "Business Administration", `/repos/admin/website` counted as administrators' | medium | `administration` counts beside words of a system only; more collections in which `admin` is a name |
| `/v1/admin/login`, a user called admin, an empty list with a date and one page at every address were reported | medium | Left out; `/admin` itself is not guessed (D-508) and has its control below it |
| The check was clean though most endpoints were not asked for, or A is an administrator | medium | Inconclusive |
| An administrator's account was sent to guessed addresses | low | It is not |
| `{"admin": {"toString": 1}}` hid all facts of an answer | low | Only texts are compared |
| Records that A was given last were not tried as B | low | They are |
| A scope of the whole document is not read, and the README did not say so | low | The README says it (D-509) |

Not changed: an endpoint that the description itself calls open (`security: []`) is still reported when its address or tag says administrators; a profile that names an administrator of the user's own organisation switches the check off for A, and the report says so. A tag such as "Admin contact" still counts.

**Jev at the end:** `jev_verify` finds the five claims supported (confidence 0.44 to 0.97; the low one is "no report has fewer Findings"). `jev_review` and `jev_gate` say `escalate`, as in the slices before, for low confidence and without naming a defect (`safe_to_apply` 0.15 to 0.44). The owner is told.

## Not in this slice

A page of HTML or a file at such an address, an endpoint for administrators that neither its address nor the description calls one, one that writes, roles between an ordinary user and an administrator, a list that is empty for A, a scope that the description asks for at its root.

## Acceptance criteria

- [x] Found and confirmed in the reference API: open to anybody, open to account A, named by a tag only, and one that no description lists.
- [x] No Finding for one that refuses A, for a page about oneself, for a system that answers every address with the same data, for `/v1/users/admin`.
- [x] Account A is an administrator by its own profile: nothing is reported for A, and the report says why.
- [x] No class of Finding is lost against the version before, and no report has fewer Findings.
- [x] An API of 150 endpoints and more still gets its known administrator endpoints judged, and a class that is tested last has a place in a full report.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.
