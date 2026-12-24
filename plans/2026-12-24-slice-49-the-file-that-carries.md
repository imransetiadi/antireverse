# Slice 49: the file that carries what is planted

Ticket: `tickets/49-the-file-that-carries.md`. Decisions D-439 and D-460 to D-466.

1. Measure on generated sites which file carries today, and whether a visitor loads it.
2. `scripts.ts`: `loadingOf` says which files load when a visitor opens the site, and which run beside a page.
3. `engine.ts`: `carriersInTurn`, and one walk in place of two steps.
4. `canaries.ts`: `holdsPlanted` can ask for room for one entry of the marker.
5. `carrier.test.ts`; the tests that had their carrier by its name name it in a page. Break each rule and see a test turn red.
6. Compare with the tree before on generated bundles: the same ones pass, nothing over the budget, no other file differs.
7. Documents, Jev on the diff, an independent review, corrections test first. Merge after 0.3.1 is published.
8. After the review: the top `index.html` decides and side pages say nothing; the entry of a circle; chunks that hand themselves over; service workers. Measure on real builds of Vite, esbuild and Rolldown too, not on generated sites alone.
