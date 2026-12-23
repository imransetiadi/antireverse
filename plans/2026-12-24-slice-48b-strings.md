# Slice 48b: more of the text is encrypted, and a full budget leaves the rest

Ticket: `tickets/48-minified-bundles.md`, section 48b.

1. Measure first: how much text of a Vite, a Webpack and a Next.js build stands in templates with expressions; what `+` does where a template calls `toString`; whether a tag can be given its pieces by hand; what a catalogue of messages costs with its strings encrypted; how deep a file can be nested.
2. Decide through Jev: the pieces of a template (D-352), tags (D-353), the order within a budget (D-354), deep files (D-355), the cut into pull requests (D-356).
3. Tests first, each seen failing:
   - `strings.test.ts`: templates with expressions run before and after; what stays; so many strings and no more.
   - `typescript.test.ts`: a string stays where TypeScript wants one; no shape stops with strings encrypted.
   - `budget.test.ts`: the catalogue has its longest strings encrypted within the budget.
4. `passes/strings.ts` (pieces, the three TypeScript rules, `atMost` and the lengths), `engine.ts` (how many fit), `types.ts`, `cli.ts` (`strings_plain`).
5. Found by the tests of the marker: a filled file leaves no room for what is planted. Decide through Jev (D-357, D-358), then `canaries.ts` (`plantedWhole`, `markerIsWhole`) and `engine.ts` (the one file is taken again). The three tests of 48a's rule are rewritten to the new rule.
6. Break each new rule on purpose and see a test turn red. Generated templates before and after. The scripts of the review of 48a again.
7. Documents; the pre-push list; journeys and bundlers locally, because the output changes.
8. Jev on the diff; independent review that reproduces what it reports, corrections test first; pull request.
9. After the review (seven findings): Jev on which file holds what is planted (D-359), the corrections test first, each new rule broken on purpose, the reviewer's scripts again, the documents, Jev on the corrected diff.
9. 48c: deep files, in the tool (D-355).
