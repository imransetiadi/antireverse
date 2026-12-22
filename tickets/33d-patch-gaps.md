# 33d. Virtual patches that read a request as the library does

**Status:** in work, D-287.

**Goal:** the Virtual patches for lodash and qs recognise the spellings that reach the vulnerable library, and leave alone a comment that only writes about them. The detection replay (ticket 33) sends 19 exploits that were tried against the vulnerable versions; five of them pass, and one ordinary comment in a form is refused by the qs patch.

**Why they pass.** The patches look for a piece of text in the body: `"__proto__.` with its quotation mark, `"constructor.prototype.`, `[__proto__]`. lodash accepts a path in many spellings (`__proto__[x]`, `a.__proto__.x`, `["__proto__"].x`, a list `["__proto__","x"]`), from a form or a query as well as from JSON. And a piece of text says nothing about where it stands: `[__proto__]` in the value of a form field is a comment, in the name of a field it is the attack.

**What to build**

1. An operator `object_path`: the request holds a path, read by lodash's own rules, that goes through `__proto__` (or `constructor.prototype`) and on to the name of a property. It reads the strings, keys and lists of a JSON body, the fields of a form, their names and their repeated values, and the pieces between quotation marks and line ends of any other text.
2. A target `query`, the whole query string read as fields, for the same operator.
3. An operator `form_key`: a text in the name of a field of a form body.
4. The catalog uses them: the two lodash path patches and the qs form patch get new conditions, and two new patches cover paths in the query.
5. A Shield of 0.2.0 keeps what it has: a patch whose conditions changed also carries the old ones.
6. The two reference exploits that did nothing to their library are corrected.

**What counts as a name.** The segment after `__proto__` is the property that every object of the program gets. It counts when it is not empty, holds no white space and is not only closing marks: `obj.__proto__. It is slow` and `(never write to obj.__proto__.)` are sentences. What stands before `__proto__` does not matter to lodash, so it does not matter here.

**Decisions (Jev)**

- The slice: `patch_gaps` 0.89 (confidence 0.88).
- The shape: `operators_that_read_like_the_library` 0.86 (0.84), over more pieces of text (0.02), refusing the word (0) and wrapping the library (0.01).
- What counts as a name: `name_without_white_space` 0.77 (0.72), over any segment (0.01) and an identifier (0.15). Jev marked "an attack on a property that program code reads is recognised" contradicted, for names with white space: see the limits. Then `not_only_closing_marks` 0.90 (0.88).
- The query: `target_query` 0.86 (0.83), over two targets (0.06).
- Text that is neither JSON nor a form: `cut_at_quotes_and_lines` 0.85 (0.82), over reading nothing else (0.01).
- Older Shields: `same_id_twice` 0.53 (**0.44**, weak), over new ids beside the old (0.11) and the new conditions only (0.03).

- The replay's traffic: `add_with_the_known_weak_spots` 0.90 (0.88), over adding only what is recognised (0.01) and leaving it as it is (0.04).

A text in quotation marks inside a value is read as a path too, wherever it stands: a GraphQL query sent as JSON, or JSON in a form field. The old conditions saw it there, by chance.

**Honest limits**

- A comment that spells out a whole path, `I changed it to foo.__proto__.bar`, is reported: lodash follows it to a property named `bar`. So is a list of tags such as `["constructor","prototype","javascript"]`. In monitor, the default, nothing is refused.
- A path that the app itself builds of several fields (`{"section":"__proto__","key":"polluted"}`) is not recognised. Nor is one that reaches the app encoded twice, compressed, or in a header.
- A property whose name holds white space can be polluted unseen. No program is likely to read one.
- Apps that turn on qs `allowDots`, and lists that the app cuts at commas, are not covered.
- A body that names `__proto__` or `constructor` is parsed once more by Shield. 100 KB of it take 1.5 to 4 ms instead of 0.2; a body that does not name them is not parsed.
- A Shield of 0.2.0 gets the old conditions: it misses the same spellings as before, refuses the same comments, and does not cover the query. Upgrading the SDK is the way to the new ones.

**Result**

| Known exploits in the replay | Before | After, the same traffic | After, corpus version 3 |
|---|---|---|---|
| Found | 14 of 19 (73.6 %) | 19 of 19 | 22 of 23 (95.6 %) |
| Comments reported | 8 of 1,500 visits | 0 of 1,500 | 9 of 1,500 |

Version 3 adds a path in the query, as one value and as a list, a backslash inside the word, and a path that the app makes of two fields: the one that is missed. It also adds three comments, one of which spells out a whole path: the nine visits are the people who send it. How many comments are like that in a real App nobody knows; the number says that Shield cannot tell them apart. Nothing changed for the other packs.

Against lodash 4.17.11 itself, 600,000 texts made of the pieces that matter to it: 64,820 changed a prototype, none of them was missed. The published Shield 0.2.0 reads the new bundle, passes over the five entries it does not know and recognises all nine exploits it recognised before.

**Acceptance**

- [ ] Every exploit of the replay is recognised, on every target that runs the patch.
- [ ] The ordinary comments of the replay are not, the one about `[__proto__]` in a form included.
- [ ] What the old conditions recognised in JSON, in newline-delimited JSON and in GraphQL is still recognised.
- [ ] A Shield of 0.2.0 reads the new bundle and applies the old conditions of the changed patches; a new Shield applies the new ones and reports nothing as unreadable.
- [ ] The Shield's matcher and the protocol's decide the same on generated requests.
- [ ] PB-01 holds with a body of 100 KB.
