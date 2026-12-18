---
title: "Ticket 24c1 — Roles and invitations"
aliases: [Ticket 24c1]
project: anti-reverse
doc: TICKET
slice: 24
version: 0.1.0
status: built, awaiting review
updated: 2026-12-18
language: en
tags:
  - anti-reverse
  - ticket
related:
  - "[[tickets/24a-user-accounts]]"
  - "[[SECURITY]]"
---

# 24c1: Roles and invitations

**What to build:** more than one person in an Organization. An Owner invites a person by email address and a role (Admin or Viewer). The invitation is a pending record, not a mail and not a token: when the invitee signs in with that exact address (the sign-in code proves they control it), the invitation is listed in `GET /v1/me` and they accept it. Owners change roles and remove members. Viewers can read and cannot change anything.

**Why this slice first (24c before 24b):** decided through Jev on 2026-12-18 (confidence 1.0): no new cryptography or dependency, bounded size. The invitation design (pending row, no mail, no token) was also decided through Jev (confidence 0.98): no new secret to leak, works without SMTP. Both are recorded in MEMORY.md §4.

**Blocked by:** nothing. Remaining 24c parts, as later slices: 24c2 API keys page (names, expiry, revocation), 24c3 closing the public `POST /v1/organizations` and moving tests and journeys to signed-in creation.

## Roles

| Role | May |
|---|---|
| `owner` | everything, and manage members (invite, change role, remove) |
| `admin` | every admin route except member management |
| `viewer` | `GET` (and `HEAD`) on admin routes only; every other method is 403 `forbidden` |

An admin key (machines) is unchanged: every admin route except member management, which is a person's. Organization always keeps at least one Owner.

## Acceptance

1. `MEMBER_ROLES` is `owner`, `admin`, `viewer`; `memberships.role` allows the three.
2. `POST /v1/members/invitations {email, role}` (role `admin` or `viewer`; Owner only; a reason is not needed) creates an invitation valid 7 days: 201 with `{invitation: {id, email, role, expires_at, created_at}}`. At most 50 pending invitations per Organization (429-class refusal `too-many-invitations`, status 409 `conflict` reason `invitation-limit`). An address that is already a member: 409 `conflict` reason `already-member`. An invitation to an address that already has a pending one replaces it (new role, new expiry).
3. `GET /v1/members/invitations` lists the pending invitations (any member, or an admin key). `DELETE /v1/members/invitations/:id` revokes one (Owner only).
4. `GET /v1/me` also lists `invitations` addressed to the signed-in user's address: Organization id and name, role, id, expiry. `POST /v1/me/invitations/:id/accept` makes the caller a member with the invited role and removes the invitation; an unknown, expired, or someone else's invitation: one 404-class answer (`not-found`). `POST /v1/me/invitations/:id/decline` removes it.
5. `PATCH /v1/members/:userId {role}` changes a role; `DELETE /v1/members/:userId` removes a member (Owner only). The last Owner cannot be demoted or removed: 409 `conflict` reason `last-owner`. Removing a member ends their access at once (the next request answers 403, a live stream closes at its next heartbeat).
6. Viewer is read-only on every admin route, by one gate in `requireKey`, not route by route. Member management is Owner only, by a second gate.
7. Every change is audited by the user: `member.invite`, `member.invitation_revoke`, `member.join`, `member.decline`, `member.role_change`, `member.remove`. Summaries name ids and roles, never addresses.
8. Console: Settings → Members lists members and pending invitations; an Owner invites, changes roles, removes and revokes; a signed-in person with an invitation sees it on the first-run page and accepts it.
9. Row-level security still scopes `invitations`; the request role reaches another Organization's invitations through the two definer functions only (list mine, accept mine), each keyed by the signed-in user's own address.
10. `npm run check`, `npm run typecheck` and the touched projects' tests pass on Linux.

## Out of scope

Mailing an invitation, passkeys (24b), API keys page (24c2), closing the public signup (24c3), ownership transfer beyond promoting another member to Owner.
