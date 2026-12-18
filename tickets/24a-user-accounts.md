---
title: "Ticket 24a — User accounts: email sign-in, sessions, members"
aliases: [Ticket 24a]
project: anti-reverse
doc: TICKET
slice: 24
version: 0.1.0
status: in progress
updated: 2026-12-10
language: en
tags:
  - anti-reverse
  - ticket
related:
  - "[[PRD]]"
  - "[[SECURITY]]"
  - "[[SDD]]"
  - "[[UIUX]]"
---

# 24a: User accounts — email sign-in, sessions, members

**What to build:** people, not keys, sign in to the Console. A person signs in with a one-time code sent to their email address, gets a session, and acts in an Organization as one of its members. The Organization admin key stays, but only for machines (CI, scripts): the Console no longer accepts it as a sign-in. Organizations made before this slice are claimed once with their admin key.

**Status:** done on 2026-12-10, merged to `main` as PR #2. Two things it left open were done in 24a1 (the browser journeys sign in; daily caps per address and network). Direction chosen by the owner on 2026-12-10: accounts are built in-house (design: the Claude Doc "Desain akun pengguna Airverse", 2026-12-10). Plan: [plans/2026-12-10-slice-24a-user-accounts.md](../plans/2026-12-10-slice-24a-user-accounts.md).

**Blocked by:** nothing. No npm dependency is added in this slice (passkeys, which need one, are 24b).

**Covers:** PRD FR-CON-01 (Organizations and members; the Owner role only), FR-CON-02 (sign-in; email code only — passkeys and MFA are 24b, social login later), stories 4–5 in part; SECURITY SC-IAM-04 (in part: the admin key is now a machine credential), SC-IAM-05 (short, revocable sessions), SC-LOG-02 (sign-ins audited); SDD §14 (authorization through one gate for every admin route), §15 (`/v1/members` in part); UIUX SCR-13 (Members, read only). Replaces D-018.

## Summary

| | Before 24a | After 24a |
|---|---|---|
| Who signs in to the Console | Whoever pastes the admin key | A person, by a one-time code mailed to their address |
| What the Console's cookie holds | The admin key itself, 7 days | An opaque session token (`ars_…`), stored by the API only as a hash; 12 h idle, 7 days at most; revocable |
| Who acts in the audit log | `admin_key` | `user` (the member) or `admin_key` (a machine) |
| Creating an Organization | Public `POST /v1/organizations`, returns the admin key | From the Console by a signed-in person, who becomes its Owner; the first admin key (for CI) is still shown once. The public route stays for scripts and tests (closed in 24c) |
| An Organization made before 24a | Admin key only | Claimed once by a signed-in person who presents the admin key; they become its Owner |
| Roles | None | `owner` only (Admin and Viewer in 24c) |
| Admin key | Console and machines | Machines only; every admin route still accepts it |

## Acceptance

1. `POST /v1/auth/email/start {email}` answers 202 the same way for every well-formed address (no account enumeration). It stores a six-digit code as a hash, valid 10 minutes, and mails it; without SMTP settings it answers 503 `sign-in-unavailable`, unless `AR_AUTH_DEV_CODES=1` (refused when `NODE_ENV=production`), which writes the code to the API's log instead.
2. At most 5 codes per address per hour and a service-wide daily cap (`AR_AUTH_CODES_PER_DAY`, default 1,000); beyond either, 429 `too-many-requests` with `Retry-After` (an hour for the address's cap, a day for the service's), still without saying whether the address has an account.
3. `POST /v1/auth/email/verify {email, code}` with the right code within its time and within 5 attempts returns a session token once and the user; the user is created on first verification. A wrong, expired, used or exhausted code: one 401 answer for all. A code is single use.
4. Sessions: token `ars_` + 43 base64url characters, stored as SHA-256; expire after 12 h without use and 7 days after sign-in; `POST /v1/auth/sign-out` revokes it; a revoked or expired session is a 401.
5. Every route that took an admin key now also takes a session plus `X-Airverse-Organization: org_…`, and acts only if the user is a member of that Organization. A session without the header or with a malformed one: 400 `organization-required`; for an Organization the user is not a member of: 403 `forbidden` (never says whether the Organization exists). Row-level security still scopes every transaction to that Organization.
6. `GET /v1/me` names the user and their memberships (Organization id, name, role). `POST /v1/me/organizations {name}` creates an Organization with the caller as Owner and returns its first admin key once. `POST /v1/me/organizations/claim {admin_key}` makes the caller Owner of the key's Organization if it has no member yet; otherwise 409 `organization-claimed`.
7. Every member action is audited as actor `{kind: "user", user_id}`; sign-in, claim and creation write entries in the Organizations concerned. Records that name who acted (Containments, Campaigns, Rules of Engagement, safe mode, Guard switch) accept a user id where they accepted a key id.
8. The live event stream re-checks the session and the membership at every heartbeat, as it re-checks a key today.
9. Console: sign-in by email and code; an Organization picker when the user has several; a first-run page to create or claim one; sign-out; Settings → Members lists the members (read only). Pasting an admin key no longer signs in.
10. `npm run verify` passes on Linux for lint and types and every touched project's tests; CI is green on the PR.

## Out of scope (later slices)

Passkeys, step-up and the passkey requirement for Owners (24b); invitations, roles Admin and Viewer, the API keys page with names, expiry and revocation, closing the public `POST /v1/organizations` (24c); social login, SSO, SCIM, federated CI tokens (later); per-address rate limiting of sign-in at the Console's edge (needs a hosted deployment).
