---
title: "Plan — slice 25f"
project: anti-reverse
doc: PLAN
slice: 25
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 25f

1. Read the CI log of the failed run: the step-up page did not leave `/step-up`.
2. Find the helper path that can type an empty code (`undefined` passes `.not.toBe(earlier)`).
3. Poll for a six-digit code that differs from the earlier one.
4. Run `abuse-rules.e2e.ts` and `audit.e2e.ts` (2 passed).
