# 33d. Virtual patches that read a request as the library does

**Status:** built 2026-12-22, D-287.

**Goal:** the Virtual patches for lodash and qs recognise the spellings that reach the vulnerable library, and leave alone a comment that only writes about them. The detection replay (ticket 33) sends 19 exploits that were tried against the vulnerable versions; five of them pass, and one ordinary comment in a form is refused by the qs patch.

**Why they pass.** The patches look for a piece of text in the body: `"__proto__.` with its quotation mark, `"constructor.prototype.`, `[__proto__]`. lodash accepts a path in many spellings (`__proto__[x]`, `a.__proto__.x`, `["__proto__"].x`, a list `["__proto__","x"]`), from a form or a query as well as from JSON. And a piece of text says nothing about where it stands: `[__proto__]` in the value of a form field is a comment, in the name of a field it is the attack.

**What to build**

1. An operator `object_path`: the request holds a path that lodash follows through `__proto__` (or `constructor.prototype`) and on to the name of a property. It reads the strings, keys and lists of a JSON body, the fields of a form, their names and their repeated values, and any other text.
2. A target `query`, the whole query string read as fields, for the same operator.
3. An operator `form_key`: a text in the name of a field of a form body, or in the header that names a multipart field.
4. The catalog uses them: the two lodash path patches and the qs form patch get new conditions, and two new patches cover paths in the query.
5. A Shield of 0.2.0 keeps what it has: a patch whose conditions changed also carries the old ones.
6. The two reference exploits that did nothing to their library are corrected.

**What counts as a name.** The segment after `__proto__` is the property that every object of the program gets. It counts when it is not empty, holds no white space, no `( ) < >`, and is not made of punctuation alone (a lone `*` counts: lists of permissions have it). `obj.__proto__. It is slow`, `(never write to obj.__proto__.)` and `<p>… obj.__proto__.</p>` are sentences. What stands before `__proto__` does not matter to lodash, so it does not matter here.

**Quotations.** To lodash `["…"]` is one name, whatever it holds, and what counts as a quotation differs between lodash 3 and 4 and with the parser that decoded the text. The first version repeated the rule of one lodash version, and the review found four ways around it. Now no quotation is read: `__proto__` counts wherever it stands between the marks of a path, in the text as it is and with its escapes undone. That holds for every text that lodash follows. Besides, it holds for `['a.__proto__.x']`, one property with an odd name.

**Decisions (Jev)**

- The slice: `patch_gaps` 0.89 (confidence 0.88).
- The shape: `operators_that_read_like_the_library` 0.86 (0.84), over more pieces of text (0.02), refusing the word (0) and wrapping the library (0.01).
- What counts as a name: `name_without_white_space` 0.77 (0.72), over any segment (0.01) and an identifier (0.15). Jev marked "an attack on a property that program code reads is recognised" contradicted, for names with white space: see the limits. Then `not_only_closing_marks` 0.90 (0.88).
- The query: `target_query` 0.86 (0.83), over two targets (0.06).
- Text that is neither JSON nor a form: `cut_at_quotes_and_lines` 0.85 (0.82), over reading nothing else (0.01).
- Older Shields: `same_id_twice` 0.53 (**0.44**, weak), over new ids beside the old (0.11) and the new conditions only (0.03).

- After the review, quotations: `ignore_quotation` 0.99 (0.99), over reading each text by both versions' rules (0.01) and writing the four spellings down as limits (0).
- After the review, HTML and Markdown: `no_round_or_angle_bracket` 0.65 (0.58), over only a segment that starts with such a bracket (0.12) and leaving it (0.09).
- After the review, `form_key` in a body that is neither a form nor JSON: `read_multipart_names` 0.88 (0.86), over the text anywhere (0.07) and writing it down (0.01).
- The replay's traffic: `add_with_the_known_weak_spots` 0.90 (0.88), over adding only what is recognised (0.01) and leaving it as it is (0.04).

A text in quotation marks inside a value is read as a path too, wherever it stands: a GraphQL query sent as JSON, or JSON in a form field. The old conditions saw it there, by chance.

**Honest limits**

- A comment that spells out a whole path, `I changed it to foo.__proto__.bar`, is reported: lodash follows it to a property named `bar`. So is a list of tags such as `["constructor","prototype","javascript"]`. In monitor, the default, nothing is refused.
- A path that the app itself builds of several fields (`{"section":"__proto__","key":"polluted"}`) is not recognised. Nor is one that reaches the app encoded twice or in a header.
- A list as a path (`["__proto__","polluted"]`) is recognised in a JSON body, a form and a query. It is not in newline-delimited JSON, in JSON inside a form field, or as a multipart field given twice. Nor is a path in YAML without double quotation marks. The old conditions missed all of these as well.
- A body that is valid JSON and says so is not read as a form. An app that mounts its form parser for any type can be reached that way; the old qs condition saw it.
- A property whose name holds white space or one of `( ) < >` can be polluted unseen. No program is likely to read one.
- Apps that turn on qs `allowDots`, and lists that the app cuts at commas, are not covered.
- A sentence in a script without spaces, `不要使用 obj.__proto__.它很慢`, is reported.
- A body is parsed once more by Shield when it names `__proto__` or `constructor`, or holds an escape that can hide them (`\u005f`, a backslash after an opened quotation). 100 KB of ordinary JSON that names the word take 1 ms instead of 0.1; bodies made to be slow take up to 7 ms, in proportion to their size. A form of 4 MB made of `a&`, for an app that allows one, keeps 135 MB until the request is answered. Other bodies are not parsed.
- A Shield of 0.2.0 gets the old conditions: it misses the same spellings as before, refuses the same comments, and does not cover the query. Upgrading the SDK is the way to the new ones.

**Result**

| Known exploits in the replay | Before | After, the same traffic | After, corpus version 3 |
|---|---|---|---|
| Found | 14 of 19 (73.6 %) | 19 of 19 | 24 of 25 (96 %) |
| Comments reported | 8 of 1,500 visits | 0 of 1,500 | 8 of 1,500 |

Version 3 adds a path in the query, as one value and as a list, a backslash inside the word, a line feed in a quotation, a form value with `=` behind it, and a path that the app makes of two fields: the one that is missed. It also adds five comments, one of which spells out a whole path: the eight visits are the people who send it. How many comments are like that in a real App nobody knows; the number says that Shield cannot tell them apart. Nothing changed for the other packs.

Against the libraries themselves: 180,000 requests made of the pieces that matter, as JSON, as lists, as forms and as queries, read by `JSON.parse`, qs 6.10.1 or `querystring` and followed by lodash 4.17.11 or 3.10.1. 17,638 changed a prototype under a name that a program could read, none of them was missed. The published Shield 0.2.0 reads the new bundle, passes over the five entries it does not know and recognises all nine exploits it recognised before.

A benign JSON body of 108 KB, middleware and `verifyBody`, 2,000 calls, three runs in turn with `main` on the same machine: half the calls take 0.18 ms or less (`main`: 0.12). The slowest one in a hundred takes 2.0, 2.1 and 2.8 ms (`main`: 1.7, 2.5 and 2.8), on this machine over the budget of 1.5 ms with and without the change: that tail is the garbage collector (slice 25i).

**Independent review**

It ran every finding against real servers with Express 4 and 5, qs, body-parser, multer and lodash. Two high, six medium, four low.

| Finding | What was done |
|---|---|
| A value with `]=` in it was split as qs does it, not as `querystring` does (Express 5's default) | Read both ways |
| JSON escapes in a form field, and lines of JSON sent as a form, no longer seen | Escapes are undone in every text; a line starts a path |
| qs makes one list of `[path]` and `path` | Names of lists are read as qs reads them |
| qs leaves a value encoded when it cannot decode it; a line feed or U+2028 in a quotation | No quotation is read any more |
| Names of multipart fields no longer seen by `form_key` | The header that names them is read |
| Comments in HTML and Markdown reported | A name holds none of `( ) < >`; such comments are in the tests and in the replay |
| 20 ms for a hostile body of 100 KB where the ticket said 4 | The word is looked for with the native search instead of cutting the text: 7 ms at most |
| Spellings missed and not written down; two untrue sentences in this ticket; rules that no test held | Written down or closed; corrected; each rule was broken in turn and a test failed |
| A bundle that lists the old conditions first is accepted | Left: the API never makes one |

**Acceptance**

- [x] Every exploit of the replay is recognised, on every target that runs the patch, but for the one under the limits (a path made of two fields).
- [x] The ordinary comments of the replay are not, the one about `[__proto__]` in a form included.
- [x] What the old conditions recognised in JSON, in newline-delimited JSON and in GraphQL is still recognised.
- [x] A Shield of 0.2.0 reads the new bundle and applies the old conditions of the changed patches; a new Shield applies the new ones and reports nothing as unreadable.
- [x] The Shield's matcher and the protocol's decide the same on generated requests.
- [ ] PB-01 holds with a body of 100 KB. Not shown: the machine at hand is over the budget with `main` as well. It is no further over it with this change.
