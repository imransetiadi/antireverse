# Plan, slice 33d: Virtual patches that read a request as the library does

Ticket: `tickets/33d-patch-gaps.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/patches.ts` | `PATCH_OPS` with `object_path` and `form_key`, `PATCH_TARGETS` with `query`; the reference reading; `fallback` of a catalog entry |
| `packages/protocol/src/policy.ts` | A bundle may list a patch id twice, the second time as the conditions for older Shields |
| `packages/shield-node/src/object-path.ts` | The same reading by hand: paths, JSON, form fields, other text |
| `packages/shield-node/src/patches.ts` | The operators, the target, and the twin of a patch id |
| `apps/api/src/patches/catalog.ts`, `activation.ts` | The new conditions, two new patches, corrected references; the twin in the bundle |
| `tests/e2e/replay/corpus.ts` | More spellings, more sentences about JavaScript |

**The reading.** The word is looked for with the native search. It counts when it starts the text, a line or a piece between double quotation marks, or stands behind `.`, `[`, `]` or a quotation mark after `[`; when such a mark follows; and when the name of a property follows that. Whether a quotation hides it is not asked (see the ticket). The text is read again with its escapes undone, at most four times. Names compare exactly: lodash knows no upper case. A JSON list is a path when it has two elements or more; an element that is a list of one counts as that one, as `String()` makes it. Fields with one name (`path`, `[path]`, `path[]`, `path[0]`) are a list, their order ignored.

**The cost.** The body is parsed only when it holds the word in one of its forms, as `contains` finds it, or an escape that could hide it (`["__pro\to__"]` is `__proto__` to lodash). Everything after takes time linear in the text. No regular expression runs on request data.

**Which body is a form.** Every body that is not JSON by its content type and by `JSON.parse`: a parser may be mounted for any type.

**Order.** Tests of the protocol (red), protocol, tests of the Shield (red), Shield, differential test, catalog and bundle, replay and baseline, documents.
