---
title: "Ticket 24g — sign in with a passkey"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24e-passkeys-required]]"
  - "[[SECURITY]]"
---

# 24g: sign in with a passkey

**What to build:** SC-IAM-01. Sign-in was always an email code, so the first factor was phishable. A member with a passkey can now sign in with it alone.

## Acceptance

1. `POST /v1/auth/passkey/options` (public) issues a single-use challenge (5 minutes, at most 5000 open); 503 `passkeys-unavailable` without WebAuthn configuration.
2. `POST /v1/auth/passkey/verify` (public) takes the assertion and the user handle, consumes the challenge, checks the signature, the counter and that the device verified the person (UV flag), and answers a session like the email sign-in. Every refusal is the same `sign-in-failed`.
3. Passkeys are registered as discoverable credentials with user verification required.
4. Console: a "Sign in with a passkey" button on the sign-in page; nothing is typed.
5. `user.sign_in` is audited in each Organization of the member.

## Not in this slice

Passkeys made earlier without a resident key may not appear in the browser's picker; the person adds a new one. No conditional UI (autofill).
