# Plan, slice 35: a page read through Google Translate is no clone

Ticket: `tickets/35-translated-pages.md`.

| File | Holds |
|---|---|
| `packages/protocol/src/beacon.ts` | `g` of a report: bounded, and never a reason to refuse the report |
| `packages/harden/src/beacon.ts` | The statement reads the two parameters as Google does and cuts them |
| `apps/api/src/detect/translated.ts` | `isTranslationOf(allowed, origin, google)`: Google's steps from the origin to the host |
| `apps/api/src/detect/beacon.ts` | The allowed check asks it |
| `apps/api/test/translated.test.ts` | Every example of Google's description, addresses seen on the live service, front parts written by hand |
| `apps/api/test/beacon.test.ts` | The page itself, a clone, the trailing dot, an older bundle, through the endpoint |
| `tests/e2e/replay/corpus.ts` | Version 5: two kinds of copies read through Google Translate |

**Order.** Protocol and API (red first), the statement, the corpus, the baseline, documents.

**Compatibility.** An older API strips `g`. A newer API takes a report without `g` as before this slice.

**What must hold whatever the address says:** a report is sent, and it is small enough to be read.
