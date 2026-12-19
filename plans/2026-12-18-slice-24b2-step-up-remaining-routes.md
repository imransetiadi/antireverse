---
title: "Plan — slice 24b2, step-up on the remaining sensitive routes"
project: anti-reverse
doc: PLAN
slice: 24
status: built — PR open
updated: 2026-12-18
language: en
---

# Plan 24b2

1. Test first: `apps/api/test/stepup-routes.test.ts` (seen failing).
2. `steppedUp(db, principal, at)` in `auth/authenticate.ts`; `requireStepUp` uses it.
3. Gate safe mode, Guard switch and Campaign start with `requireStepUp`; Policy `publish` takes `mayPromote` and answers `stepUpRequired` when a Rule is promoted without it.
4. Console actions call `stepUpRedirect`; journeys call `stepUpHere`.
5. Update existing tests that act as a member; docs; independent review; `jev_gate`; PR.
