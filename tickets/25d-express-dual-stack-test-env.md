---
title: "Ticket 25d — the express dual-stack test does not need host IPv6"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25d: the IPv4-mapped / IPv6 prefix check runs on a host without IPv6

**Problem:** `packages/shield-node/test/express.test.ts` listened on `::` and fetched `http://[::1]`. On a host with no IPv6 stack (a container) the listener never opens and the test times out after 5 s. CI has IPv6, so it never showed there.

## Acceptance

1. A test sets the peer address on the socket in a middleware ahead of Shield (`::ffff:127.0.0.1`, `::1`) and expects `127.0.0.0/24` and `0:0:0::/48`. Shield reads `socket.remoteAddress` through the same code as for a real peer. It runs everywhere.
2. The check over a real dual-stack socket stays, gated with `it.runIf(HAS_IPV6)` (a probe that listens on `::1`). Where the host has IPv6 (CI) coverage is unchanged; elsewhere it is reported as skipped, not failed.
3. No bound is loosened, no source change.
