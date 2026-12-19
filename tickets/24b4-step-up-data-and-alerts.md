---
title: "Ticket 24b4 — step-up on retention, erase and alert channels"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24b3-step-up-containment-allowlist]]"
  - "[[SECURITY]]"
---

# 24b4: step-up on retention, erase and alert channels

**What to build:** the review of 24b3 named acts that destroy evidence or change who hears of an attack, still open to a stolen session.

## Acceptance

1. A member without a step-up in the last ten minutes gets 403 `step-up-required` on `PUT /v1/organization/retention` when it shortens the period (nothing changes), `POST /v1/subjects/erase`, `POST /v1/alert-channels` and `DELETE /v1/alert-channels/:id`.
2. Lengthening the retention is not asked. An admin key is never asked.
3. Console: a refused act goes to `/step-up` and back; the journeys step up first.
