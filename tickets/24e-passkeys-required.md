---
title: "Ticket 24e — passkeys required for Owner and Admin"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24b-passkeys-and-step-up]]"
  - "[[SECURITY]]"
---

# 24e: passkeys required for Owner and Admin

**What to build:** SC-IAM-01 and threat TP-16. Today an email code confirms every sensitive act, so whoever reads the mailbox is the Owner. Let the operator require a passkey instead, without locking anyone out.

## Acceptance

1. `AR_REQUIRE_PASSKEYS=1` (default off). Then, for an Owner or Admin acting as a member, only a step-up made by passkey counts for the sensitive acts; admin keys are never asked.
2. The session records how it was stepped up (`stepped_up_by`, migration 0056).
3. An Owner or Admin with no passkey may step up by code, and that code adds the first passkey but confirms nothing else.
4. Once they have a passkey, `POST /v1/me/step-up/code/start` and `/code` answer 403 `passkey-required`. Removing a passkey needs a passkey step-up.
5. `GET /v1/me/passkeys` says `required`; the Security page says so and what to do.

## Out of scope

Passkey sign-in, a grace period, a per-Organization setting, recovery beyond the operator turning the flag off.
