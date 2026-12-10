---
title: "Plan — slice 24a1: daily caps on sign-in codes; browser journeys sign in"
project: anti-reverse
doc: PLAN
slice: 24
updated: 2026-12-10
language: en
---

# Plan — slice 24a1

Ticket: [tickets/24a1-sign-in-limits-and-journeys.md](../tickets/24a1-sign-in-limits-and-journeys.md). Branch `claude/project-thread-rqy0bm`. Jev was not reachable from the cloud session (no MCP server, no key there): the choices below went to the owner in the report instead.

## Steps (test first)

1. **Database** — `accounts-db.test.ts`: the address's daily cap, the client network's cap across addresses, refused requests not recorded (seen failing on the old signature). Migration 0051: `email_codes.client`, its index, the nine-argument `auth_code_issue` (order: address day, address hour, client day, service day; the address day first so that a refusal names the longer wait, found in review). The six-argument function stays.
2. **Settings** — `sign-in-settings.test.ts`: two new variables, same rule as `AR_AUTH_CODES_PER_DAY` (seen failing). `readCap` shared by the three caps; `SignInDeps` and `startApi` carry them.
3. **Route** — `accounts.test.ts`: the address's daily refusal and its detail; the network's refusal and its detail; the forwarded address taken from a loopback peer only; a malformed forwarded value falls back to the peer (seen failing). `signInClient` in `routes/accounts.ts`; two new problem types.
4. **Console** — `visitor.test.ts`, `accounts-api.test.ts`, `accounts-actions.test.ts` (seen failing): `visitorAddressFrom` (last `X-Forwarded-For` entry, one address or nothing), `startEmailSignIn(email, visitorAddress)` sends `X-Airverse-Client-Address`.
5. **Journeys** — `support/sign-in.ts` signs in with an address of its own and the code from the fake SMTP mails; each journey calls it where it opened `/`. The e2e API lifts the per-network cap. CI job `e2e` on Linux.
6. **Docs** — README variables, OPERATION §12, MEMORY D-222/D-223 and a handoff.

## Choices made (for the owner)

| Choice | Picked | Other options |
|---|---|---|
| Address's daily cap | 10 a day (with 5 an hour) | 20; none |
| Client network's daily cap | 30 a day per /24 or /48 | per full address (stores an address); 50 or more |
| Whose network behind the Console | the visitor's, forwarded by the Console from a loopback peer | the Console's own (one bucket for every visitor: a second service-wide cap) |
| Which `X-Forwarded-For` entry | the last (written by the nearest proxy, or by Next.js from the socket when none) | the first (the visitor writes it) |

## As built

As planned. Local evidence (Linux): the touched API, protocol and console tests pass; `npm run check` and `npm run typecheck` clean; the e2e API's sign-in by fake SMTP mail checked by hand over HTTP. The browser journeys could not run in the cloud session (Chromium downloads are blocked there): CI's `e2e` job is their first run.
