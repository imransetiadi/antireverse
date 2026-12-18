---
title: "Plan — slice 24c1, roles and invitations"
project: anti-reverse
doc: PLAN
slice: 24
status: built, awaiting review
updated: 2026-12-18
language: en
related:
  - "[[tickets/24c1-roles-and-invitations]]"
---

# Plan: slice 24c1 — roles and invitations

Ticket: [tickets/24c1-roles-and-invitations.md](../tickets/24c1-roles-and-invitations.md). Branch `claude/project-thread-2wqf4o`; the PR is not merged without the owner's word.

## Constraints

- Test first, seen failing. No new dependency.
- `invitations` is a tenant table (RLS). Cross-tenant reads by the invitee go through definer functions keyed by the user's own address.
- No address in an audit summary.

## Steps

- **A. Schema (0052):** roles widened; `memberships` gets UPDATE and DELETE grants; `invitations` table; `auth_user_invitations(user_id, now)` and `auth_invitation_respond(id, user_id, accept, now)`.
- **B. Protocol:** `MEMBER_ROLES`, `inv` id prefix, request and response schemas, audit actions, member principal role.
- **C. API:** `routes/members.ts` (invite, list, revoke, change role, remove), `/v1/me` invitations, accept and decline; the role gate in `requireKey`; last-owner rule; live stream re-check.
- **D. Console:** Members page actions, invitation on first-run page.
- **E. Docs, Jev gate, independent review, PR.**

## Decisions

Jev, 2026-12-18: 24c before 24b (1.0); pending row without mail or token (0.98).

## As built (2026-12-18)

- Migration `0052_roles_and_invitations.sql`; API `routes/members.ts`, `auth/sessions.ts` (invitation and role helpers), the Viewer gate and `requireOwner` in `auth/authenticate.ts`; Console actions, `member-list`, `invite-form`, `invitation-list`, invitations on `/`.
- Tests seen failing first: `invitations-db.test.ts` (8, before the migration) and `members.test.ts` (14, before the routes). Written after their code: the Console's tests (`members-components`, `accounts-actions`, `accounts-api` additions) and the updates of existing tests (era seed, audit coverage, protocol lists).
- The API project passes except `attestation-keys.test.ts` "backs off for a minute…", which fails the same way on `main` in this container.
- Not run: the Playwright journeys (no sign-in change here) and the macOS-only sandbox tests.
