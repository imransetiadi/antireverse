---
title: "Plan — slice 24a, user accounts"
project: anti-reverse
doc: PLAN
slice: 24
status: in progress
updated: 2026-12-10
language: en
related:
  - "[[tickets/24a-user-accounts]]"
---

# Plan: slice 24a — user accounts

Ticket: [tickets/24a-user-accounts.md](../tickets/24a-user-accounts.md). Work on branch `claude/project-thread-qtd5l7`; the PR is not merged without the owner's word.

## Global constraints

- Test first: every step starts with a failing test, seen failing.
- No npm dependency added. Codes, tokens and hashes use `node:crypto`.
- Identity tables are not tenant tables: the request role `ar_app` gets **no** grant on `users`, `email_codes` or `sessions`. It reaches them only through `SECURITY DEFINER` functions that do one narrow thing each (the pattern of `auth_lookup_key`). `memberships` is a tenant table with row-level security like every other.
- A secret (code, token, admin key) is never logged, stored in clear, returned twice or put in an audit summary. An email address is never put in an audit summary (the audit rule of slice 18a).
- One answer for every failure that could reveal whether an address, account, session or Organization exists.
- Existing admin-key behaviour is unchanged: every admin route keeps accepting the key, so CI, scripts, the HTTP journeys and the probes keep working.

## Steps

### A — Schema (migration 0050)

`users` (`usr_` id, normalised email, unique), `email_codes` (address, code hash, expiry, attempts, used), `sessions` (`ses_` id, user, token hash, created, last used, absolute expiry, revoked), `memberships` (Organization, user, role `owner`). Definer functions: issue a code within the caps, consume a code (creating the user on first use), create, look up (with idle and absolute expiry), touch and revoke a session, list a user's memberships across Organizations, read a user's email, count an Organization's members (for claim). Widen the actor columns: audit entries gain actor kind `user` with `actor_user_id`; Containments, Campaigns and Rules of Engagement accept a `usr_` id where they accepted a `key_` id; safe mode and the Guard switch gain actor kind `user` (as built: one name, `user`, everywhere). Tests: grants (no direct access), RLS on memberships, each function's edges, the upgrade check over every prefix still passes.

### B — Protocol

Id prefixes `usr`, `ses`; session token pattern `ars_…`; request and response schemas for the auth and `/v1/me` routes; audit actor `user`; new audit actions (`user.sign_in`, `organization.claim`; as built, no `member.add`: a member is added only by creating or claiming, both audited); problem types `sign-in-unavailable`, `rate-limited`, conflict reason `organization-claimed`.

### C — API: sign-in and sessions

`apps/api/src/auth/`: code issue and verification, session lookup, a mail sink (SMTP, the dev log sink behind `AR_AUTH_DEV_CODES=1`, refused in production, or a test sink). Routes `/v1/auth/email/start`, `/v1/auth/email/verify`, `/v1/auth/sign-out`, `/v1/me`.

### D — API: the member principal on every admin route

`requireAdmin(db)` accepts an admin key, or a session with `X-Airverse-Organization` naming an Organization the user is a member of. The principal gains `{kind: "member", userId, sessionId, organizationId, role}`. Every use of `principal.keyId` goes through one helper (`actorOf`) that yields the key or the user; `auditActor` writes `user`. The live stream re-checks the session and membership. Routes `/v1/me/organizations` (create) and `/v1/me/organizations/claim`, and `GET /v1/members`. Tests: a cross-tenant matrix (a member of A cannot act in B with B's id), every admin route answers the same for key and member, audit actors.

### E — Console

Session cookie holds the session token; Organization cookie holds the chosen Organization; the API client sends both. Sign-in page by email and code; picker; first-run page (create or claim); sign-out; Settings → Members. Admin-key sign-in removed.

### F — Documents, review, PR

README (what is missing, the new variables), SECURITY and SDD as built notes, MEMORY decisions and handoff, then an independent review that reproduces what it reports, fixes test-first, push, CI green, PR.

## Verification

`npm run check`, `npm run typecheck`, and the Vitest projects `protocol`, `api`, `api-timing`, `console`, `e2e` (HTTP) on Linux one project at a time (`setsid -w`, as the CI notes of 2026-12-09 explain); the whole suite on macOS in CI.

## Decisions (recorded in MEMORY.md §4)

D-214 to D-221, in MEMORY.md. Jev (CLAUDE.md rule 1) is not reachable from this cloud session; the owner decided the direction, and the defaults below were stated to the owner in the design document.

## As built (2026-12-10)

- The actor kind is `user` in audit entries, safe mode and the Guard switch; the audit action list gains `organization.claim` and `user.sign_in` only.
- The Console keeps two cookies: `ar_session` (the session token) and `ar_org` (the chosen Organization). Its API client passes them as one opaque, server-only credential and sends `Authorization: Bearer ars_…` with `X-Airverse-Organization`.
- Tests written after their code, not seen failing first: the API's session tests for the live stream and the Shield routes, the Console's session-cookie tests (`apps/console/test/session.test.ts`), and the updates of existing tests to the new cookies and actors.
- Not updated: the Playwright browser journeys (`tests/e2e/*.e2e.ts`), which create an Organization on `/` with no sign-in. They are not run in CI and no browser was available in this session; they need a sign-in step (with `AR_AUTH_DEV_CODES=1`) before they run again.
- Jev was not reachable from this session (CLAUDE.md rule 1); the decisions went to the owner through the design document.
