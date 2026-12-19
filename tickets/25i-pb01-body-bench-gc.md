---
title: "Ticket 25i — PB-01 body scenario: the tail is the collector"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25i: investigate the PB-01 bench flake (2026-11-18, p99 1,533 µs, "not investigated")

**Finding (reproduced, 3 runs of 3 alone and 1 in the full bench):** the 100 KB body scenario reads p50 85 µs and p95 200 µs but p99 2.0 to 2.4 ms. A `perf_hooks` gc observer shows 53 to 55 minor collections (1 to 3 ms each) and 2 to 6 major ones in 2,200 calls; the 23 to 34 calls over 1.5 ms are the ones that overlap a collection. `--max-semi-space-size=64` brings p99 to 478 µs. It is the collector on a small young generation, not a change in Shield's work.

## Acceptance

1. The bench prints, for the body scenario, the run's collections (minor, major, total and longest time) and how many calls took more than 1,500 µs. The budget and its check are unchanged.
2. PERFORMANCE.md §4 records the finding, the numbers and the open question (allocate less on this path).
3. No budget loosened, no Shield code changed. Jev picked `report_gc` (0.76) over `reduce_alloc` (0.16) and `raise_budget` (0).
