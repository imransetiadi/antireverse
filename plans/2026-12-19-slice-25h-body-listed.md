---
title: "Plan — slice 25h"
project: anti-reverse
doc: PLAN
slice: 25
status: built
updated: 2026-12-19
language: en
---

# Plan — slice 25h

1. Protocol: optional `body_listed` in `EventSignatureSchema`, refused without a body (test first, seen failing).
2. Shield: `signatureOf` takes the request and `bodyTypes`; three new tests first (seen failing), then 14 existing expectations gain the field.
3. API: the replay read selects it (`signature_body_listed`); the replay judges it; a store-and-simulate test first (seen failing).
4. Parity: add listed and unlisted bodies to the traffic and to the model of `signed`; mutate the new branch and see three tests fail.
5. api + console + protocol: 6,555 passed; shield-node 1,289 passed, 2 inventory fake-clock tests failed on this branch before slice 25g (PR 30) merged.
