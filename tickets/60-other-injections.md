# 60. Files, templates and document databases

**Status:** built 2026-12-24. Decisions D-470 to D-478. Slices 52, 55 and 57 to 59 are the engine this extends.

## What is missing

The scanner finds a value that becomes part of an SQL query (slices 52 and 58) and one that a page repeats. A tester tries three more places where a value may end up, each with one harmless request and its counterpart:

- the name of a **file**, so that `../` leaves the folder;
- the text of a **template**, so that an expression in it is calculated;
- the filter of a **document database**, so that `user[$eq]=…` is read as an operator.

## What it builds

| Class | Severity | Proof |
|---|---|---|
| SC-19 A value leaves the folder of a file | high | The answer holds `ID=` and `NAME=` of `/etc/os-release`, the public description of a Linux distribution, on lines of their own; the answers to the plain value and to a name that the server does not know do not |
| SC-20 A value is run as a template | high | The product of two numbers comes back between two words of ours, where the request held only the two numbers |
| SC-21 Operators of a document database are accepted | high | Ten answers follow `[$eq]` with the value (true, five times) and, in turns, `[$eq]` with another value and an operator that does not exist (false, three and two times), in the order of slice 58. An error 500 is an answer to a false one: that is how these databases refuse an operator, or a text where they want a date |

- **Files** (D-470): two requests, `../` eight times and the absolute path, for parameters named like a file (`file`, `path`, `imagePath`, `template_name`, `lang` …) or with a value like `report.pdf`, two parameters for an endpoint. An endpoint that answers 404 to a made-up name is tried as well.
- **Templates** (D-471): `{{a*b}}`, `${a*b}`, `<%= a*b %>` and `#{a*b}`, one request each, only for a value that comes back, with the quote, in the answer to the quote, which is sent anyway.
- **Document databases** (D-472): `[$eq]` only. `[$ne]` would open the records of other people. A server that does not know brackets answers as without the parameter (D-477). At a 502, a 503 or no answer the test stops: the target may have gone down, and the request is not sent again (D-478).
- **When** (D-476, in place of D-473): all after the SQL conditions. Files, templates for the first ten values that come back, operators, the other templates (D-475).
- **Up to where** (D-474): 800 requests stay. Every test is given up to about 90 endpoints, 80 with two accounts; up to ten more, only tests of this slice are left out, and the report counts those endpoints.
- **The gate** lets a parameter's name end with one of the two operators for the scanner only, and sends the brackets encoded.

## Decisions by Jev

| Question | Pick | Probability, confidence |
|---|---|---|
| Next slice | `other_injections` | 0.72, 0.68 |
| Which file (D-470) | `os_release` | 0.52, **0.44** (`inside_then_os_release` 0.41) |
| Which templates (D-471) | `where_the_value_comes_back` | 0.71, 0.65 |
| Which operators (D-472) | `eq_only` | 0.81, 0.77 |
| When (D-473) | first `all_last`, asked again with the costs: `files_and_templates_before_conditions` | 0.30, 0.16; then 0.34, **0.21** |
| 100 endpoints do not get every test (D-474) | `keep_800_and_say_90` | 0.53, **0.44** |
| An API that repeats every value (D-475) | `first_ten_then_the_rest_last` | 0.52, **0.44** |
| After the review: when (D-476) | `all_new_after_sql` | 0.51, **0.41**. Jev marked the requirement that no SQL Finding is lost as contradicted; the comparison below shows that it holds |
| A parameter with a value of its own, on a server that ignores brackets (D-477) | `keep_and_say_it` | 0.77, 0.72 |
| 502, 503 or no answer after the made-up operator (D-478) | `stop_inconclusive` | 0.91, 0.89 |

The low ones were followed; the owner is told.

Only at `safe-active`, only where the signed Rules allow query strings, also signed in as test account A.

## Not in this slice

A file name in a path (`/files/report.pdf`), Windows servers, a server that appends an ending to the name, commands of the operating system, a value that is stored and run later, a template expression in a header, an operator for a parameter whose value is not known, a file whose content comes back in base64, a template where the quote is refused or taken out.

## Measured

The version before and this one on 180 models of an API (10 to 400 endpoints; none, one or two accounts; with and without values that come back and a parameter that names a file): the older classes have the same Findings in every one of them, and on 180 more with a parameter `lang` on every list.

## Acceptance criteria

- [x] Each of the three is found and confirmed in the reference API, in a query and signed in, and its trap is not reported.
- [x] A server that repeats the value, one that checks the folder, one that ignores the parameter and one that reads any nested value give no Finding.
- [x] No request asks for a record beside those of the plain request, or for a file that names a user; where a server ignores the brackets, the README says what it answers.
- [x] An API of 100 endpoints (90 with two accounts) still gets every test that it got before.
- [x] An independent review has reproduced what it reports; confirmed findings are corrected test first.

## Independent review

Twelve findings, one heavy, each reproduced by the reviewer and corrected test first unless it says otherwise:

1. **Heavy:** the file tests came before the SQL conditions without a share. With `lang` on every endpoint an API of 80 endpoints lost an SQL Finding. All new tests come after the conditions now (D-476).
2. Where brackets are not parsed, the request lists what the filter would hide. Kept, and said in the README (D-477).
3. Two endpoints of one path shared the plain answer that conditions are compared with: a Finding of slice 58 was lost.
4. A database that refuses a text for a date or an identifier with a 500 ended the test. A 500 to a false one is an answer now.
5. 502, 503 and no answer end the test: left so on purpose (D-478), and the ticket says it.
6. An endpoint that gives 404 for the made-up file name counted as missing and got no file test.
7. Names such as `imagePath`, `template_name` and `logFile` were not seen as names of a file.
8. Checks were "clean" although the budget had ended before some values.
9. Quotes written as `\u0022` and indented lines hid the file. Content in base64 stays unseen.
10. Checks were "clean" after an answer that did not come or could not be read.
11. The README did not say that the value has to come back with the quote.
12. A server that gives a standard file with `NAME=` and `ID=` for every unknown name was reported. An unknown name is asked for before a Finding now.

The reviewer also broke the code on purpose: eight such changes passed the tests. Tests hold seven of them now; the eighth makes no difference any more. The corrections were read by nobody else.

Jev on the final diff: all five claims of completion verified (confidence 0.94, 0.72, 0.96, 0.92, 0.98). The review and the gate answered `escalate` for low confidence, with no defect named (composite 0.55 and 0.62 for the two halves of the diff; the gate, which also saw the tests, 0.70).
