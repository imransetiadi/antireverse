---
title: "Ticket 25h — Shield records whether a body's media type was in bodyVerified"
project: anti-reverse
doc: TICKET
slice: 25
status: built — PR open
updated: 2026-12-19
language: en
---

# 25h: `signature.body_listed` on the Event (follow-up of slice 11, D-070)

**Problem:** an enforcing Shield refuses a signed body at once unless its media type is in `bodyVerified.types` (D-058), and defers to the body hook only for listed types. The Event recorded the body state (`checked`, `unchecked`, `mismatch`, `none`) but not whether the type was listed, so the simulation replay called every valid signed body undecidable (`body_verification` of `SIMULATION_NOT_SIMULATED`).

## Acceptance

1. The Event's `signature` has an optional `body_listed` boolean: present only for a request with a body (`checked`, `unchecked`, `mismatch`), absent otherwise and from an older Shield; the schema refuses it anywhere else. No migration: Events are stored as JSON.
2. Shield records it from the same media-type test the requirement uses (parameters and case ignored; false when `bodyVerified` is absent).
3. The replay judges a signature Rule with it: valid + body `checked` or `unchecked` + not listed → `would_fail_signature` (certain); valid + `checked` + listed → passes; listed + `unchecked`, or no `body_listed`, stays undecidable. OPTIONS is still undecidable.
4. The parity test (replay against Shield's own `decide`) now includes listed and unlisted bodies and agrees exactly; removing the new branch makes three tests fail.
5. `body_verification` stays in the list of what is not simulated: it still applies to a listed body whose hook never ran and to Events from an older Shield.
