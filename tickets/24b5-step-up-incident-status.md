---
title: "Ticket 24b5 — step-up on Incident status changes"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24b4-step-up-data-and-alerts]]"
  - "[[SECURITY]]"
---

# 24b5: step-up on Incident status changes

**What to build:** the last sensitive write without the step-up gate. `PATCH /v1/incidents/:id` (acknowledge, resolve) needs a recent step-up for a member; an admin key never does.

## Acceptance

1. A member without a recent step-up gets 403 `step-up-required`; after a step-up it reaches the route.
2. An admin key is not asked.
3. Console: the action sends the person to `/step-up` and back to the Incident.
4. The detection journey steps up before acknowledging.
