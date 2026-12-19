---
title: "Ticket 25a — the attestation-keys back-off test works as root"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25a: the attestation-keys back-off test no longer depends on file permissions

**Problem:** `attestation-keys.test.ts` "backs off for a minute after a failed rotation write" made the write fail with a read-only directory (`chmod 0500`). The user root ignores directory permissions, and cloud sessions and containers run as root, so the write succeeded and the test failed on every full run there. CI (not root) was green. The code was right; the test did not force the failure.

## Acceptance

1. The failure is forced the same way for every user: the key directory is moved away and a plain file stands in its place (the store makes a missing directory, but nothing can be written below a file).
2. The test passes as root and as another user, and still fails when the back-off is removed (checked by mutating `retryAt`).
3. No test is skipped or loosened.
