---
title: "Ticket 24a1 — Daily caps on sign-in codes; browser journeys sign in"
aliases: [Ticket 24a1]
project: anti-reverse
doc: TICKET
slice: 24
version: 0.1.0
status: in review
updated: 2026-12-10
language: en
tags:
  - anti-reverse
  - ticket
related:
  - "[[Ticket 24a]]"
  - "[[SECURITY]]"
---

# 24a1: Daily caps on sign-in codes; browser journeys sign in

**What to build:** the two things 24a left open. (1) One client could spend the service's daily cap of sign-in codes (`AR_AUTH_CODES_PER_DAY`) by asking codes for many addresses, and lock everyone out (the risk named in D-215). Add a daily cap per address and a daily cap per client network. (2) The Playwright browser journeys still created an Organization without signing in; make them sign in, and run them in CI if that is cheap and reliable.

**Status:** done; merged to `main` as PR #3 on 2026-12-17. Asked by the owner on 2026-12-10 ("oke lanjut" to the proposal of this follow-up); the values below were chosen by the thread and stated to the owner, who can change them. Plan: [plans/2026-12-10-slice-24a1-sign-in-limits.md](../plans/2026-12-10-slice-24a1-sign-in-limits.md).

## Acceptance

1. `POST /v1/auth/email/start` refuses, after the hourly cap of 5 per address: the address's 11th code in a rolling day (`AR_AUTH_CODES_PER_ADDRESS_PER_DAY`, default 10); the 31st code asked from one client network in a rolling day, whatever the address (`AR_AUTH_CODES_PER_CLIENT_PER_DAY`, default 30); then the service's daily cap as before. Each daily refusal is 429 `too-many-requests` with `Retry-After: 86400` and a detail of its own; none says whether the address has an account. A refused request records nothing.
2. A client network is the prefix of the client address (IPv4 /24, IPv6 /48, D-025's form); the row keeps the prefix, never the address, and is removed after a day like every code row.
3. The client address is the socket's peer, except from a loopback peer (the Console; the API listens on localhost only), where `X-Airverse-Client-Address` carries the visitor's address when it is one address. The Console sends the last entry of the `X-Forwarded-For` header it received.
4. Every cap is read at start-up as a whole number from 1; anything else stops the start.
5. The old six-argument `auth_code_issue` stays beside the new one (expand now, contract later).
6. Every Playwright journey signs in by a code read from the e2e API's fake SMTP mails before it creates its Organization; the journey that checked the `ar_admin` cookie checks `ar_session`. CI runs them in a job of their own on Linux.

## Out of scope

Captcha or proof of work on the sign-in form; caps at a proxy in front of the Console; a per-network cap on code verification (each code already allows 5 guesses).
