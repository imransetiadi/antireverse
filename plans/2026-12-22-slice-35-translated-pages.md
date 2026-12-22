# Plan, slice 35: a page read through Google Translate is no clone

Ticket: `tickets/35-translated-pages.md`.

| File | Holds |
|---|---|
| `apps/api/src/detect/translated.ts` | `translatedOrigin(origin)`: the origin under which Google Translate serves it, or null |
| `apps/api/src/detect/beacon.ts` | The allowed check compares with it as well |
| `apps/api/test/translated.test.ts` | Every example of Google's description, and what has no name |
| `apps/api/test/beacon.test.ts` | The page itself, a clone, the trailing dot, through the endpoint |
| `tests/e2e/replay/corpus.ts` | Version 5: a copy read through Google Translate |

**Order.** The naming (red first), the check, the corpus, the baseline, documents, review.

**Cost.** The names are worked out only for a report whose origin ends with `.translate.goog`, for at most 20 allowed origins.
