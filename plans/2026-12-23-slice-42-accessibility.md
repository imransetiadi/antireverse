# Slice 42: every page of the Console is checked for accessibility

Ticket: `tickets/42-accessibility.md`.

1. Measure: axe-core in all journeys before each action, 320 px, text at 200 %, focus.
2. `tests/e2e/support/`: `accessibility.ts` (what is looked at), `test.ts` (when), `routes.ts` and `scanned-routes.ts` (that no route is left out). `accessibility.e2e.ts` shows each kind of defect found, `accessibility.test.ts` the routes.
3. See the journeys fail, then correct the Console: titles, names of buttons, the list of a Campaign, scrolling regions, long names, error colour, regions.
4. `settings-pages.e2e.ts` for the pages that no journey opened.
5. Gate catalog, QASUITE.md §13, UIUX.md §12, README.
6. Independent review, corrections, Jev on the diff, PR.
