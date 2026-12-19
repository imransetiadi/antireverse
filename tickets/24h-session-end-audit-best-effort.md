---
title: "Ticket 24h — session end and revoke-others survive an audit failure"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24d-member-sessions]]"
  - "[[SECURITY]]"
---

# 24h: session end survives an audit failure

**What to build:** a known limitation of 24d. `DELETE /v1/me/sessions/:id` and `POST /v1/me/sessions/revoke-others` end the sessions first and write the audit entry after; if the write failed, the person got a 500 for something that happened.

## Acceptance

1. If the audit write fails after the session is ended, the route still answers 204 (revoke) or 200 with the count (revoke-others).
2. The failure is logged as a warning (action and error name only).
3. Rotation uses the same helper.
