---
title: "Ticket 24b2 — step-up on the remaining sensitive routes"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-18
language: en
related:
  - "[[tickets/24b-passkeys-and-step-up]]"
  - "[[SECURITY]]"
---

# 24b2: step-up on the remaining sensitive routes

**What to build:** slice 24b gated keys, members, invitations, deletion and passkeys behind a recent step-up. The other acts that can take a customer's protection down or start an attack are still open to a stolen session. Gate them the same way.

## Acceptance

1. A signed-in member (not an admin key) setting App safe mode (`PUT …/safe-mode`) or the Guard switch (`PUT …/guard-switch`) without a step-up in the last ten minutes gets 403 `step-up-required`; nothing changes.
2. Setting a virtual patch to enforce (not back to monitor) asks too.
2b. Starting a Campaign (`POST /v1/campaigns`) asks first, before any other check.
3. Publishing a Policy, or rolling one back, asks only when it promotes a Rule to Enforce; nothing is stored without the step-up. Monitor-only changes are not gated.
4. An admin key is never asked.
5. Console: a refused act goes to `/step-up` and returns to the page it came from; the Playwright journeys step up first.

## Out of scope

Mandatory passkeys (SC-IAM-01), session rotation, app-scoped roles, a second approver.
