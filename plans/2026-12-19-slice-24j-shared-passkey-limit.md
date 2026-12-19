---
title: "Plan — slice 24j"
project: anti-reverse
doc: PLAN
slice: 24
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 24j

1. Test first: two apps on one database; 15 + 15 challenges from one forwarded visitor, then both refuse. Seen failing.
2. Migration 0058; `issueLoginChallenge(db, challenge, at, client)`; the in-memory map is removed.
3. Docs, gate, PR.
