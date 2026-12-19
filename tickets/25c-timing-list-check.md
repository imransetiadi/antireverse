---
title: "Ticket 25c — a check that keeps vitest.timing.ts complete"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25c: every test file that measures time is late or cleared

**Problem:** the list in `vitest.timing.ts` is kept by hand; its first reading missed five files, and a new file with a tight bound would sit in the parallel group until it flaked.

## Acceptance

1. `tools/gate/test/timing-list.test.ts` scans every test file for `performance.now()` or `hrtime`: each is in `TIMING_FILES` (runs late) or in `CLOCK_CLEARED` (with a reason); never both; no stale entry.
2. The scan found 17 files outside both lists. Four are CPU-bound under a tight bound and now run late: shield-node `counter-store`, `match`, `patches`, and api `campaign-redact`. The other 13 are cleared with the reason (a wait with slack, a lower bound, or no duration); two of them (protocol `patches`, `policy`) are CPU work in a project that has no late twin, and say so.
3. No bound is loosened and no test is skipped.
