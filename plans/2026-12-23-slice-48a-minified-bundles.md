# Slice 48a: a minified bundle is accepted, and fast

Ticket: `tickets/48-minified-bundles.md`.

1. Measure first: time and size on minified chunks of Webpack and Next.js; where the time goes. Prototype the renaming from the lists outside the repository to learn whether it is fast and what it corrects.
2. Tests first, each seen failing:
   - `mangle.test.ts`: the five shapes; short names stay; a name twice in a pattern; a second declaration; a class in two scopes; a shorthand property.
   - `behaviour.test.ts` or a new `renaming.test.ts`: generated scripts run before and after in `node:vm`.
   - `budget.test.ts` and `engine.test.ts`: a minified file is accepted with the default budget and carries Canaries.
   - `mangle-slow.test.ts` in `harden-timing`: 20,000 names in seconds.
   - printing: no white space of the printer's own, and what must keep a space keeps it (`a + +b`, `a - -b`, `a < !--b`, a regular expression after a division, `in` in the head of a `for`).
3. `mangle.ts`, then `babel.ts`. The four tests that compare printed text are rewritten to what they mean.
4. `bundled.mjs`: the minified builds; the job must stay inside its 15 minutes.
5. By hand: the static export of Next.js through the tool with the default budget, in Chromium before and after.
6. Documents; the pre-push list; journeys and bundlers locally.
   - Added before the push: a TypeScript file with types in it came out wrong. `typescript.test.ts`: a bank of shapes, each through the compiler before and after Harden, compiled and run; seen failing, then the pass reads type annotations and keeps what is only declared.
7. Independent review that reproduces what it reports, corrections test first, Jev on the diff, pull request.
   - Done: 12 findings. The review's 116 TypeScript shapes and 57 more join the bank first (48 tests seen failing), then the corrections (D-347 to D-350), then each new rule is broken on purpose to see a test turn red, then the review's scripts once more.
