---
title: "Plan — slice 24b5, step-up on Incident status"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24b5

1. Test first in `stepup-routes.test.ts` (403, admin key, after step-up), seen failing.
2. `requireStepUp(db)` on the PATCH route; Console `stepUpRedirect` in `updateIncidentAction`.
3. Journey `detection.e2e.ts` steps up before acknowledging.
4. Docs, review, PR.
