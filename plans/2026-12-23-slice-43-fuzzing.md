# Slice 43: hostile input is made up by the thousand

Ticket: `tickets/43-fuzzing.md`.

1. `tests/e2e/fuzz`: `parts.ts` (what input is made of), `requests.ts` (requests as bytes), `shop.ts` (the application, which says what it saw), `shield.ts` (a Shield with everything on), `service.ts` (an API with one of everything in it), `run.ts` (seed and time).
2. Properties with an answer to compare with: the application itself, the second implementation, Node's own reading, the API's schemas.
3. Each failure: is the property wrong, or the product? A defect of the product gets a test of its own in its package, seen failing, and then the correction.
4. Correct: names in brackets in virtual patches; `readWith`; the bound on nesting in `limitBody`.
5. Night: `.github/workflows/fuzz.yml`. Timing list, CI split, gate catalog.
6. QASUITE.md §3 and §7, README, OPERATION.md §5, MEMORY.md.
7. Independent review, corrections, Jev on the diff, PR.
