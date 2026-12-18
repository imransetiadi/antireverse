---
title: "Plan — slice 24b, passkeys and step-up"
project: anti-reverse
doc: PLAN
slice: 24
status: in progress
updated: 2026-12-18
language: en
related:
  - "[[tickets/24b-passkeys-and-step-up]]"
---

Test first at each step: see it fail, then write the code.

- **A. WebAuthn module** (`apps/api/src/auth/webauthn.ts`): minimal CBOR reader, COSE ES256 key to a Node public key, authenticator data parser, `verifyRegistration`, `verifyAssertion`. Unit tests build credentials with `node:crypto`.
- **B. Schema** (migration 0054) and its tests: `passkeys`, `webauthn_challenges`, `sessions.stepped_up_at`, definer functions.
- **C. Protocol**: schemas, ids (`pk_`), audit actions and target kind, problem codes (`step-up-required`, `passkeys-unavailable`), limits.
- **D. API**: routes under `/v1/me`, store, `requireStepUp` gate on the sensitive routes, config. Update tests that act as a member on those routes (a helper steps up by email code).
- **E. Console**: Settings → Security, step-up page, actions redirect on `step-up-required`, client component for `navigator.credentials`.
- **F. Docs, Jev gate, independent review, PR.**
