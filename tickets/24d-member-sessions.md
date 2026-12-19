---
title: "Ticket 24d — member sessions: list, end, rotate"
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

# 24d: member sessions

**What to build:** SC-IAM-05 (sessions short-lived and rotated) and threat TP-16. A person cannot see where they are signed in, cannot end a session they do not recognise, and a session token never changes during its life.

## Acceptance

1. `GET /v1/me/sessions`: the person's live sessions (not revoked, not past seven days, not idle twelve hours): id, created, last used, expires, `current`. Never a token. Another person's sessions never appear.
2. `DELETE /v1/me/sessions/:id`: ends one of the person's own sessions (204); another person's, an ended one or a malformed id is 404.
3. `POST /v1/me/sessions/revoke-others`: ends all but the one asking; answers how many.
4. `POST /v1/me/session/rotate`: the session in use gets a new token (returned once); the old token is refused at once; the absolute expiry and the step-up mark stay.
5. Audit: `session.revoke`, `session.revoke_others`, `session.rotate` by the user in each of their Organizations, naming the session id, never a token.
6. Console: Settings → Security lists the sessions, ends one, signs out of all others; every step-up rotates the cookie.
7. Migration 0055: definer functions only; the request role still has no grant on `sessions`.

## Out of scope

Unusual-location or device re-authentication, rotation without a step-up, mandatory passkeys, app-scoped roles.
