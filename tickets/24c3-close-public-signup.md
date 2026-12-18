---
title: "Ticket 24c3 — Close the public Organization signup"
project: anti-reverse
doc: TICKET
slice: 24
status: built, awaiting review
updated: 2026-12-18
language: en
related:
  - "[[tickets/24a-user-accounts]]"
  - "[[tickets/24c1-roles-and-invitations]]"
---

# 24c3: Close the public Organization signup

**What changed:** `POST /v1/organizations` needs no key and answers with an admin key. Since 24a a signed-in person makes an Organization with `POST /v1/me/organizations`, so the public route is an unauthenticated write surface that sidesteps accounts. It is now closed by default.

**Decision (D-228):** Jev preferred 24c3 over 24c2 at confidence 0.5 and judged the full migration of tests and journeys too large for one PR. This slice keeps the closure and drops the migration: the route answers 403 `signup-closed` unless the operator sets `AR_PUBLIC_ORGANIZATIONS=1` (scripts, the release gate, tests). Removing the route altogether is left for a later slice.

## Acceptance

1. Without `AR_PUBLIC_ORGANIZATIONS=1` the route answers 403 `signup-closed` for any body, before the body is read, and creates nothing.
2. With `1` it behaves as before and the API logs a warning at start. `0`, empty or unset leave it closed; any other value stops the start.
3. The Console, which never calls the route, and the Playwright journeys run with it closed.
4. The release gate's own API (`load-smoke`, `rrs-run`) opens it for the Organization it makes.

Tests seen failing first: `apps/api/test/public-signup.test.ts`. Existing tests keep working through `makeTestApi` (default open) and the `api` and `e2e` Vitest projects' environment.
