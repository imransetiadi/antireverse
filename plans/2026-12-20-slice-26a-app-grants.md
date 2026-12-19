---
title: "Plan — slice 26a"
project: anti-reverse
doc: PLAN
slice: 26
status: in progress
updated: 2026-12-20
language: en
---

# Plan — slice 26a

1. Protocol: `member` in `MEMBER_ROLES`; `APP_ROLES`; request and response schemas of the grant routes.
2. Migration 0060: `memberships.role` allows `member`; `app_memberships` (tenant table, row-level security, foreign keys cascade from the membership and the App).
3. Store: read a member's grants, set, remove, list; the filtered App list.
4. Gate: in `requireKey`, a `member` is allowed only on `/v1/apps/:appId/**` with a grant (viewer: GET and HEAD); the live-stream re-check asks the same.
5. Routes: `GET`, `PUT`, `DELETE` under `/v1/members/:userId/apps`; role change and removal clear grants.
6. Tests first, seen failing; then plumbing tests the migration breaks (upgrade era seed, audit coverage, retention, export, entrypoints, problem list).
7. SECURITY.md paragraph, MEMORY decision D-256 and handoff; independent review; PR.
