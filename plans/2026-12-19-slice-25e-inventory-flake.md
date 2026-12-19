---
title: "Plan — slice 25e"
project: anti-reverse
doc: PLAN
slice: 25
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 25e

1. Find the real-clock sleep that decides a negative check (`sleep(DELAY / 2)`).
2. Move that test to the fake-timer group; advance to delay-1, then 1.
3. Run the file twice (18 passed each); mutate the first step to delay+1 and see it fail; restore.
