---
title: "Plan — slice 24k"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24k

1. Tests first in `passkey-recovery.test.ts` (reset, refusals, audit), seen failing (404).
2. Migration 0059 `auth_passkeys_reset`; `resetPasskeys`; route in `members.ts`; protocol schema, audit action, conflict reason `member-is-self`.
3. Console: API function, action, button, notice; component and action tests.
4. Docs, gate, PR.
