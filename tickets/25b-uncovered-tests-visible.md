---
title: "Ticket 25b — the tests no CI job runs are written down and checked"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25b: make the loss of macOS coverage visible

**Problem:** the owner dropped the macOS job (2026-12-19). The 20 files and two projects in `vitest.macos.ts` therefore run in no CI job; the only record was a comment in `ci.yml` and a memory note.

## Acceptance

1. QASUITE.md has a section "Tests that no CI job runs" with every file and project of the list and its reason, and says what must be checked on a Mac.
2. A gate test fails when a file or project on the list is missing from the section, or when the section names a file that is not on the list: a new macOS-only file cannot be added unnoticed.
3. No test is skipped or weakened; no behaviour changes.
