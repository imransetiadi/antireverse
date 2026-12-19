---
title: "Plan — slice 24d, member sessions"
project: anti-reverse
doc: PLAN
slice: 24
status: built — PR open
updated: 2026-12-19
language: en
---

# Plan 24d

1. Migration 0055: `auth_session_list`, `auth_session_end`, `auth_session_end_others`, `auth_session_rotate`.
2. Protocol: session schemas, three audit actions.
3. Tests first (`apps/api/test/sessions.test.ts`, seen failing with the routes unmounted), then `routes/sessions.ts`.
4. Console: list component, actions, rotation after step-up; journey `sessions.e2e.ts`.
5. Existing lists updated (migrations, entrypoints, audit coverage, deletion routes, audit labels).
6. Independent review, `jev_gate`, PR.
