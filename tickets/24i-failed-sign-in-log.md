---
title: "Ticket 24i — failed sign-ins leave a log line; passkey limit counts the visitor"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24g-passkey-sign-in]]"
  - "[[SECURITY]]"
---

# 24i: failed sign-ins are visible; the passkey challenge limit counts the right client

**What to build:** a run of refused sign-ins left no trace, and the per-client limit of the passkey challenge (24g) keyed on the socket peer, which behind the Console is always loopback, so every visitor shared one bucket.

## Acceptance

1. A refused email code or passkey assertion writes `sign-in refused kind=code|passkey client=<8 hex>`: a keyed hash of the client network (key made at start, in memory); no address, no prefix, no email.
2. The passkey challenge limit counts the client network the Console forwards (`X-Airverse-Client-Address`), as the email sign-in does.

## Not in this slice

A stored count or an audit entry: the audit chain belongs to an Organization and a failed sign-in belongs to none. Jev's wording was "audit ... as a count"; this slice is the lighter log line.
