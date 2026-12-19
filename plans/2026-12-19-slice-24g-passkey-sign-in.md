---
title: "Plan — slice 24g, sign in with a passkey"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24g

1. Protocol: `PasskeySignInOptionsSchema`, `PasskeySignInRequestSchema`.
2. Migration 0057: `webauthn_login_challenges` and two definer functions (issue with cap, consume once).
3. `webauthn.ts`: optional `userVerification` expectation (flag 0x04).
4. Routes `/v1/auth/passkey/options` and `/verify`; tests first in `passkey-sign-in.test.ts` (success, single use, no UV or expired or wrong handle, another person's passkey, 503).
5. Console: server actions, `PasskeySignIn` client component, registration with `residentKey: required`.
6. Journey `passkey-sign-in.e2e.ts` with a virtual authenticator.
7. Docs, review, gate, PR.
