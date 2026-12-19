---
title: "Ticket 25f — the step-up helper waits for a real new code"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25f: `stepUp` no longer types an empty code

**Problem:** `abuse-rules.e2e.ts` failed once on PR 28 (and passed on one rerun): after "Confirm" the page was still on `/step-up`. The helper in `tests/e2e/support/sign-in.ts` waited with `expect.poll(() => codeMailedTo(address)).not.toBe(earlier)`. `codeMailedTo` answers `undefined` when the shared mail file cannot be read or parsed (another worker is writing it), and `undefined` is "not the earlier code", so the poll could pass at once and the test typed an empty code.

**Cause is a reading of the code, not a reproduction:** the CI artifact with the page text was not available, and the failure is rare. The fix removes the one way the helper can type nothing.

## Acceptance

1. The poll returns a code only when it differs from the earlier one, and must match six digits.
2. `abuse-rules.e2e.ts` and `audit.e2e.ts` pass locally; no timeout changed, nothing skipped, no source change.
