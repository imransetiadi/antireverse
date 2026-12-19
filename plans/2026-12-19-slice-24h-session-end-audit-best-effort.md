---
title: "Plan — slice 24h"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24h

1. Test first: spy on the database so organization-scoped transactions (the audit writes) fail; revoke and revoke-others must still succeed. Seen failing (500).
2. One `recordBestEffort` helper in `routes/sessions.ts` used by revoke, revoke-others and rotate.
3. Docs, gate, PR.
