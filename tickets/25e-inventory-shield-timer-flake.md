---
title: "Ticket 25e — the inventory-shield start-delay test runs on a fake clock"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25e: no real sleep decides "nothing sent yet"

**Problem:** "shortly after start when no Policy is fetched" slept half of `INVENTORY_START_DELAY_MS` (500 ms) on the real clock and then expected no inventory. On a loaded host the sleep can overshoot the whole 1 s delay, so the inventory was already sent and the test failed. It passed on rerun.

## Acceptance

1. The test runs in the fake-timer group: it advances to one millisecond before the delay and expects nothing, then advances one millisecond and expects exactly one inventory.
2. Mutation check: advancing past the delay in the first step makes the test fail.
3. No bound loosened, no test skipped, no source change.
