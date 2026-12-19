---
title: "Ticket 24k — an Owner resets a member's passkeys"
project: anti-reverse
doc: TICKET
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
related:
  - "[[tickets/24e-passkeys-required]]"
  - "[[SECURITY]]"
---

# 24k: reset a member's passkeys (lost device)

**What to build:** with `AR_REQUIRE_PASSKEYS=1`, a member who lost their only passkey was locked out until the operator turned the flag off. An Owner can now reset the member's passkeys.

## Acceptance

1. `POST /v1/members/:userId/passkeys/reset`: Owner (a signed-in member, after a step-up; an admin key is not an Owner); the target must be a member of the Organization; never oneself (409 `member-is-self`); 404 otherwise; only for a person whose one membership is in this Organization.
2. It removes every passkey of the member and ends all their live sessions, in one definer function (migration 0059); answers `{passkeys_removed, sessions_ended}`.
3. The member signs in with an email code and adds a new passkey (the code adds the first one, 24e).
4. One audit entry `passkey.reset` by the Owner, naming the member's id and the counts, never an address.
5. Console: "Reset passkeys" beside "Remove" on Settings → Members, for Owners.

## Known limits

The reset is refused (409 `member-in-other-organization`) for a person who is a member of another Organization too, because a passkey is the person's and the reset would reach into that Organization (found by independent review, fixed test-first). That person, and a single Owner who lost their only passkey, still need the operator to turn the flag off.
