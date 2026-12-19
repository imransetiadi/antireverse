---
title: "Plan — slice 24e, passkeys required"
project: anti-reverse
doc: PLAN
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
---

# Plan 24e

1. Tests first: `apps/api/test/passkeys-required.test.ts` (seen failing).
2. Migration 0056; `markSteppedUp` takes the method; `steppedUp` asks for `passkey` when the principal is `passkeyOnly`.
3. `requirePasskeys` in `AppDeps` and `startApi`; the code routes refuse once a passkey exists; removing one is strict.
4. Console: `PasskeyRequiredError`, message, Security notice.
5. Docs, independent review, `jev_gate`, PR.
