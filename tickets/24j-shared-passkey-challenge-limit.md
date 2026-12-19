---
title: "Ticket 24j — passkey challenge limit shared across API processes"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24i-failed-sign-in-log]]"
  - "[[SECURITY]]"
---

# 24j: the passkey challenge limit lives in the database

**What to build:** the per-client limit of `POST /v1/auth/passkey/options` was kept in process memory, so with several API replicas each had its own count. It now counts live challenges per client network in `webauthn_login_challenges` (migration 0058: `client` column, new issue function).

## Acceptance

1. At most 30 live challenges per client network (prefix, never a full address), across processes sharing one database; the table's overall cap stays 5000.
2. A used or expired challenge frees its slot.
3. Refusal: 429 `too-many-passkey-challenges`, `Retry-After: 300`.

## Known limit

The count is not locked against two processes asking at the same instant, so the limit may be passed by a few.
