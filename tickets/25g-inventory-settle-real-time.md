---
title: "Ticket 25g — the inventory fake-clock tests wait in real time for disk I/O"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25g: `settle` counts real time, not turns of the event loop

**Problem:** the fake-timer tests of `inventory-shield.test.ts` (slice 25e moved one more into the group) wait for real disk I/O (the lockfile read) with `settle`, which spun `setImmediate` 5,000 times. On a loaded host the loop turns faster than the disk answers, so the count ran out first: two full `shield-node` runs here failed in this group (the 60 s fallback test, then the start-delay test), while each passed alone.

## Acceptance

1. `settle(condition)` waits up to 5 s of real time in 5 ms sleeps (`sleep` of `node:timers/promises` is not faked; no clock is read); `idle()` is a 50 ms real wait for the checks that expect nothing to happen.
2. Two full `shield-node` runs pass (1,288 passed, 1 skipped; before: one failure in each of two runs).
3. No bound loosened, no test skipped, no source change.
