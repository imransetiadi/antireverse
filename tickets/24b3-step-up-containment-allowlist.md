---
title: "Ticket 24b3 — step-up on containment and allowlist"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24b2-step-up-remaining-routes]]"
  - "[[SECURITY]]"
---

# 24b3: step-up on containment and allowlist

**What to build:** the review of 24b2 found three sensitive acts of a member still open to a stolen session: blocking an Actor or network, lifting a block, and adding a range to the never-block list.

## Acceptance

1. A member without a step-up in the last ten minutes gets 403 `step-up-required` on `POST /v1/findings/:id/ignore`, `POST /v1/incidents/:id/containments`, `POST /v1/containments/:id/lift` and `POST /v1/allowlist`, before any other check.
2. An admin key is never asked. Removing an allowlist entry is not gated.
3. Console: a refused act goes to `/step-up` and back; the journey steps up first.
