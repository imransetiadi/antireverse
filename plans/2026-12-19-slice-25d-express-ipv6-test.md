---
title: "Plan — slice 25d"
project: anti-reverse
doc: PLAN
slice: 25
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 25d

1. Seen failing: the old test times out at 5 s in a container with no IPv6.
2. Add the spoofed-peer test (middleware before `shield.express()`), seen passing without IPv6.
3. Keep the real dual-stack test behind `it.runIf(HAS_IPV6)`.
4. Run `express.test.ts` (27 passed, 1 skipped here); CI runs the gated test.
