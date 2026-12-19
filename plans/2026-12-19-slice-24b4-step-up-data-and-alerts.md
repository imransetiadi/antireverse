---
title: "Plan — slice 24b4, step-up on retention, erase and alert channels"
project: anti-reverse
doc: PLAN
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
---

# Plan 24b4

1. Test first in `apps/api/test/stepup-routes.test.ts` (seen failing).
2. `requireStepUp` on erase and the channel routes; `steppedUp` inside the retention transaction, only for a shortening.
3. Console `stepUpRedirect`; journeys `stepUp`/`stepUpHere`.
4. Docs, independent review, `jev_gate`, PR.
