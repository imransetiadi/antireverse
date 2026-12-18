---
title: "Ticket 24c2 — API keys page"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-18
language: en
related:
  - "[[tickets/24c1-roles-and-invitations]]"
  - "[[SECURITY]]"
---

# 24c2: API keys page

**What to build:** admin keys (`aro_…`) are the machine credentials of an Organization (CI, scripts). Today there is one, it is shown once at creation, it never expires and nothing can revoke it. An Owner can now see every key of the Organization, make more admin keys with a name and an optional expiry, and revoke admin keys. Chosen through Jev on 2026-12-18 (confidence 1.0) over passkeys (24b).

## Acceptance

1. `GET /v1/keys` (any admin principal): every key of the Organization, admin and Shield: id, kind, name, App and Environment for Shield keys, the prefix and last four characters, created, expires, revoked, and who made it. Never a secret.
2. `POST /v1/keys {name, expires_in_days?}` (a signed-in Owner; not a key, an Admin or a Viewer): a new admin key, returned once. Name 1–64 characters after trimming; expiry 1–365 days, absent for none. At most 20 active admin keys per Organization (409 `conflict` reason `key-limit`).
3. `DELETE /v1/keys/:id` (Owner): revokes an admin key at once (204; the key is refused from the next request; an unknown, already revoked or Shield key is 404). A Shield key is not revoked here: it belongs to its App.
4. An expired key is refused as a revoked one is (401), by the API's clock; a live stream using it closes at its next heartbeat.
5. Audit: `key.create` and `key.revoke` by the user, naming the key id, name and expiry, never the key.
6. Console: Settings → API keys lists the keys with their state (active, expired, revoked); an Owner makes a key (shown once) and revokes admin keys.
7. Migration 0053 adds name, expires_at, created_by and revoked_by to `api_keys`; the key lookup gains an overload that takes the time.

## Out of scope

Renaming, rotation in place, Shield key revocation, last-used tracking.
