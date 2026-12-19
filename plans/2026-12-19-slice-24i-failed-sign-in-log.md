---
title: "Plan — slice 24i"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24i

1. Tests first in `sign-in-failures.test.ts` (two clients forwarded through loopback; log lines), both seen failing.
2. `auth/sign-in-failure.ts` (keyed hash, log line); `signInClient` exported and used by the passkey routes for the limit and the log.
3. Docs, gate, PR.
