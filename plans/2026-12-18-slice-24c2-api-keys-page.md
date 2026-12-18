---
title: "Plan — slice 24c2, API keys page"
project: anti-reverse
doc: PLAN
slice: 24
status: in progress
updated: 2026-12-18
language: en
related:
  - "[[tickets/24c2-api-keys-page]]"
---

# Plan: slice 24c2 — API keys page

Ticket: [tickets/24c2-api-keys-page.md](../tickets/24c2-api-keys-page.md). Branch `claude/project-thread-2wqf4o`.

- **A. Schema (0053):** columns; `auth_lookup_key(hash, now)`; the one-argument function keeps its name and answers for now().
- **B. Protocol:** schemas, audit actions and target kind, conflict reason `key-limit`.
- **C. API:** `routes/keys.ts`, store functions, the API clock in `requireKey` and `stillAuthorized`.
- **D. Console:** page, create and revoke actions, navigation.
- **E. Documents, Jev gate, independent review, PR.**

Test first at each step.
