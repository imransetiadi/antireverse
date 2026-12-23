# 50. A DNS record alone proves ownership, also when a Campaign starts

**Status:** built and reviewed, 2026-12-24; done when its pull request is merged. Plan: [plans/2026-12-24-slice-50-dns-proof-is-enough.md](../plans/2026-12-24-slice-50-dns-proof-is-enough.md). Decisions D-370 to D-377.

**Asked by the owner (2026-12-24):** "untuk prove ownership cukup dengan DNS record saja, ga perlu serve file", then "ubah ya". To prove ownership a DNS record alone must be enough; serving a file must not be needed.

## What was true before this slice

| Step | What it asked for |
|---|---|
| Verify, and the daily re-check | The TXT record at `_airverse-challenge.<host>`, **or** the token at `https://<host>/.well-known/airverse-verification.txt` (D-069). A DNS record alone was enough here. |
| The start of every Campaign | **The file, always**, whichever method had verified the Target: one GET of the well-known file from the pinned address had to answer the token, or the Campaign was refused with `target_not_verified` (D-105). |
| Creating a Campaign | Refused when the Rules of Engagement excluded the file's path, because every start read it. |

So a Target could be verified by DNS and still never be tested. An API host often cannot serve a static file at all.

## What to build

1. **The start of a Campaign asks DNS first.** After the start authorization, the runner looks the TXT record up again, now. If it holds the Organization's token, ownership is proven: no file is requested, and the first request the target sees is the engine's first probe.
2. **The file stays as a second way** (D-370). Only when the record does not hold the token (no record, another value, or our lookup failed) does the start fall back to what it did before: the file's path is authorised, the address is pinned, and the gate requests the file from the pinned address.
3. **The start is authorised without a path** (D-371): a new pure `authorizeStart` in the protocol holds every rule of `authorizeTest` except the excluded paths, and shares its implementation with it. A Campaign outside its window or above the signed intensity is still refused at start. Every request, the file's included, is still authorised with its own path by the gate.
4. **Rules that exclude the file's path** (D-372) refuse a Campaign at creation only for a Target whose last successful check passed by the file. A Target proven by DNS is never refused, hidden or warned for a file it does not serve.
5. **The Console and the documents say it:** the DNS record is the way, and it is enough for everything; the file is for whoever cannot edit DNS.
6. **A Campaign that sent nothing is not "completed"** (D-373). With the file, every Campaign that ran had sent at least the file's request. With the record, a Campaign whose every probe the Rules refuse sends nothing at all; the database already forbids `completed` without a sent request (`campaigns_end_is_final`). Such a Campaign ends as failed with the new reason `nothing_sent`. One whose requests got no response at all ends as failed with `nothing_answered` (D-376).
7. **The words of an end are true for both proofs** (D-374). "N requests sent (the ownership check included)" is written only when the Campaign's own log holds the request for the file; otherwise "N requests sent".

## What does not change

- Verify and the daily re-check: DNS first, then the file, as before.
- The gate: its nine checks, the pin, TLS for the name, the budgets, the request log.
- `authorize` for a request: the 26 hours of freshness, scope, excluded paths, intensity, window.
- A Campaign whose proof is the file behaves exactly as before, request for request.
- No migration, no change of a stored row, no change of the SDK packages.

## Why DNS alone is safe enough here

- The record is read at the moment the Campaign starts, not taken from a check that may be 26 hours old.
- Whoever can write a TXT record under a name controls that name; certificate authorities issue certificates on the same proof (ACME DNS-01).
- A name pointed at somebody else's server does not get tested: every request of a Campaign is HTTPS to the pinned address with the certificate validated for the name. That server would have to hold a certificate for the customer's name.

**Honest limit:** the file bound the proof to the very server that is tested; the DNS record binds it to the name, and TLS binds the name to the server. An Organization that controls a name and holds a valid certificate for it on a server it does not own could have that server tested. The same Organization could have served the file from that server too.

## Acceptance criteria

- [x] A Campaign for a Target whose TXT record holds the token starts and runs while the host serves no file: no request for the well-known file reaches the target, and the audit entry of the start says ownership was read from the DNS record.
- [x] That Campaign starts also when the Rules of Engagement exclude the file's path.
- [x] When the record is gone or holds another value and the file is served, the Campaign starts through the file, as before. When neither proves it: `target_not_verified`.
- [x] A lookup of ours that fails or never answers does not hang the start and does not prove anything: the start falls back to the file.
- [x] A Campaign outside its window, above the signed intensity, out of scope or with a stale Target is refused at start before DNS or the target is asked anything.
- [x] `authorizeStart` and `authorizeTest` give the same answer for every state and request whose path is not excluded.
- [x] Creating a Campaign with Rules that exclude the file's path: 202 for a Target with method `dns`, 409 `campaign-verification-path-excluded` for a Target with method `file`. The Console's launch form follows the same rule.
- [x] The Target page presents the DNS record as the way and the file as the alternative.
- [x] README, PRD, SDD, SECURITY and UIUX say what is built.
- [x] A Campaign that sent nothing, or whose requests got no response, is never `completed`.
- [x] A Campaign whose Rules were replaced, whose window closed or whose Target lapsed during the lookups of the start is refused, not started.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-370 | DNS alone is enough everywhere; the file stays as an optional second method; the start asks DNS first and falls back to the file | `dns-enough-file-optional` 0.87, confidence 0.84. Removing the file everywhere 0.07; dropping the start check 0.00 |
| D-371 | The start is authorised by a pure `authorizeStart` without the excluded-path rule | `authorize-start-function` 1.00. Leaving window and intensity to the first probe: contradicts "refused at start" |
| D-372 | The early refusal for Rules that exclude the file's path stays only for Targets whose stored method is `file` | `early-check-for-file-targets` 0.89, confidence 0.87 |
| D-373 | A Campaign whose engine ended with no request sent ends as failed, `nothing_sent`; the database rule that a Campaign completes only after a sent request stays, and there is no migration | `nothing-sent-reason` 1.00. Dropping the database rule, or counting the DNS lookup as a request: 0.00 |
| D-374 | Whether an end says "(the ownership check included)" is read from the Campaign's request log: a request that left with source `ownership`, or with no source and the file's path as its target. The gate is not changed | `read-from-log-by-source-or-target` 0.99 |
| D-375 | The end-to-end harness keeps the file as the default proof of an Organization, so every suite written before this slice keeps its meaning request for request; the main suite runs once per proof | `file-default-plus-dns-suite` 0.95, confidence 0.94 |
| D-376 | `completed` needs a request that got a response. Two exact reasons otherwise, both failed: `nothing_sent` when no request left, `nothing_answered` when requests left and none has a response | `second-reason-nothing-answered` 0.91, confidence 0.89. One reason for both 0.07; `target_unhealthy` contradicts "the words are true" |
| D-377 | The start authorization and the Rules version are read again in the transaction that claims the Campaign, for both proofs | `inside-the-claim-transaction` 0.97, confidence 0.96 |

No selected candidate contradicted a stated requirement.

## The independent review, and what was done

No way around the proof of ownership was found (25 hostile TXT answers, 8 malformed tokens, 60,000 generated states for `authorizeStart` against `authorizeTest`, every start check in the old and the new order). Six findings, each reproduced by the reviewer and corrected test first:

| | Finding | Correction |
|---|---|---|
| 1, medium | A `passive` Campaign with the record as proof against an address where nothing listens, or whose certificate is for another name, ended `completed` with 0 checks run | D-376, `nothing_answered` |
| 2, medium to low | Between the start authorization and the claim lie two lookups of up to 5 s each. Rules replaced, a window closed or a Target lapsed meanwhile: the Campaign was claimed, the audit log said that every start check passed, and the gate refused the first probe | D-377 |
| 3, low | A request that a dead process left `sending` was counted as sent in the numbers and as not sent in the reason: "nothing_sent; 1 request sent" | One definition: `requests_sent` decides between the two reasons |
| 4, low | Seven lines that no test proved | Tests for each; nine mutations, all caught now |
| 5, low | The log line of such an end named the engine's reason, not the one written | The written one |
| 6, low | This ticket said 201 where the API answers 202 | Corrected |

Also changed from its list of concerns: the launch form says why a Target verified through the file can be missing, and the help of the status *Failed* no longer says "ended early". Left as they are, and known: a start can hold one of the two places of the queue for up to 10 s when DNS is slow (it was 5 s); with the record as proof, a name that points at a server which does not answer for it gets up to five connection attempts, and no request, where the file's check made one.

Jev on the corrected diff: the 9 completion claims verified (0.66 to 1.00; the weakest, a shutdown during the lookup, is proved by a test in two forms), `jev_review` *escalate* for low confidence only (composite 0.77, safe to apply 0.67 for the API and 0.57 for the Console), no defect named. The owner is told with the pull request. The corrections themselves were not read by a second reviewer: each has a test that failed before it, and nine mutations are caught.

## Out of scope

Removing the file method · other DNS record types (CNAME) · DNSSEC validation of the lookup.
