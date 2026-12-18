---
title: "Ticket 24b — passkeys and step-up"
project: anti-reverse
doc: TICKET
slice: 24
status: in progress
updated: 2026-12-18
language: en
related:
  - "[[tickets/24c2-api-keys-page]]"
  - "[[SECURITY]]"
---

# 24b: passkeys and step-up

**What to build:** a member registers passkeys (WebAuthn credentials), and the most sensitive Console acts need a fresh proof that the person is at the keyboard (step-up). Chosen through Jev on 2026-12-18 (`passkeys_register_and_stepup`, confidence 0.58, no contradicted requirement) over passkey sign-in alone, an email-code step-up alone, and a keys-only cut. Built in-house with `node:crypto` (D-214): no new dependency.

## Acceptance

1. Passkeys. A signed-in member lists, registers and removes their own passkeys (`GET/POST/DELETE /v1/me/passkeys`, registration options at `POST /v1/me/passkeys/options`). Verification: one-time challenge (5 minutes, bound to the user), origin and relying-party id from configuration, user presence, ES256 (P-256) only, attestation `none` only, no duplicate credential, at most 10 passkeys a member. A passkey has a name (1–64).
2. Step-up. A session carries the time of its last step-up. A step-up is either a passkey assertion (`POST /v1/me/step-up/options`, `POST /v1/me/step-up`: challenge, signature, sign counter that must not go back, user presence) or a fresh email code (`POST /v1/me/step-up/code/start`, `POST /v1/me/step-up/code`, the sign-in code and its caps). It lasts 10 minutes by the API's clock.
3. Gate. On a session principal, these routes refuse without a step-up in the last 10 minutes: 403 `step-up-required`: make and revoke admin keys, invite, revoke invitations, change roles and remove members, request Organization deletion, and add or remove a passkey (so that a stolen session token cannot register its own passkey and step up with it: found in the independent review). An admin key is a machine credential and is not asked.
4. Configuration: `AR_WEBAUTHN_RP_ID` and `AR_WEBAUTHN_ORIGIN`. Without them the passkey routes answer 503 `passkeys-unavailable`; step-up by email code still works.
5. Audit by the user, naming ids, never credential material: `passkey.add`, `passkey.remove`, `session.step_up` (method in the summary).
6. Console: Settings → Security (list, add with the browser's own prompt, remove); a refused act goes to a step-up page (passkey, or email code) and back to where it came from. A browser journey with a virtual authenticator.
7. Migration 0054: `passkeys`, `webauthn_challenges`, `sessions.stepped_up_at`, all behind definer functions (no grant to the request role).

## Not in this slice

Making passkeys mandatory for Owner and Admin (SC-IAM-01), passkey sign-in, RS256/EdDSA, attestation formats, second approver, step-up for kill switches and the other sensitive routes (they follow in 24b2).
