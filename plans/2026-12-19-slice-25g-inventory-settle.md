---
title: "Plan — slice 25g"
project: anti-reverse
doc: PLAN
slice: 25
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 25g

1. Seen failing: a full `shield-node` run fails in the fake-timer group of `inventory-shield.test.ts`; each file alone passes.
2. Replace the turn count by a real-time wait (`settle`) and a fixed short wait (`idle`).
3. Run the project twice: both pass.
