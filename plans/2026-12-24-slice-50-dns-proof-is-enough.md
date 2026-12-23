# Slice 50: a DNS record alone proves ownership, also when a Campaign starts

Ticket: `tickets/50-dns-proof-is-enough.md`. Decisions D-370 to D-377.

## The start of a Campaign, in order

1. The switches, the Rules bound at creation and their age: unchanged.
2. `authorize.start(organizationId, { host, intensity })`: verified and fresh, Rules, scope, intensity, window. No path. A refusal ends the start with its reason, before anything is asked of DNS or the target.
3. The TXT record at `_airverse-challenge.<host>`, looked up now (`checkDnsChallenge`, 5 s of its own, ended by a stop).
4. Only if the record does not hold the token: `authorize` for the file's path, as before (`verification_path_excluded`).
5. The one resolution and the pin: unchanged, with 5 s of its own.
6. The gate is made. Only if the record did not hold the token: `gate.ownership()`, as before.
7. The claim, and the audit entry of the start, which says how ownership was read. The authorization of step 2 is read again in the same transaction (D-377, after the review).

## Steps, each test first

1. **Protocol.** `authorizeStart(state, { host, intensity, at }, options)` beside `authorizeTest`, one shared implementation. Tests: each refusal in order; the excluded path does not refuse; agreement with `authorizeTest` over a table of states and requests with no excluded path.
2. **API, authorization.** `evaluateStartAuthorization` and `authorize.start` (`prove/authorize.ts`). Tests against the database: the API's clock decides freshness, a malformed request throws.
3. **API, DNS at start.** `checkDnsChallenge` exported from `prove/verify.ts` (what `checkOwnership` already used, with a signal). The runner's start as above. New `apps/api/test/campaign-dns-start.test.ts` against the local TLS target: DNS alone and no file; the file's path excluded; the record gone and the file served; neither; a lookup that rejects; a lookup that never answers; a refusal of the start authorization asks DNS nothing; a stop during the lookup.
4. **API, creation.** `routes/campaigns.ts`: the 409 for Rules that exclude the file's path only when the Target's method is `file`. Tests in `campaign-routes.test.ts`.
5. **Words of the API.** The audit entries of start and end, the problem text of the 409.
6. **Console.** `eligibility()` follows step 4; the Target page (DNS as the way, the file as the alternative); the texts of the end reasons. Unit tests, the stubs, and the browser journey `prove-targets.e2e.ts` if its words change.
7. **End to end.** As first planned, the harness would have verified by DNS and every suite would have lost its first request: 24 tests of four suites failed that way, each for the count alone. Changed with Jev (D-375): `setupOrg` takes `{ proof: "dns" | "file" }` and the file stays its default, so the suites written before this slice are unchanged; `tests/e2e/campaign.http.test.ts` runs once per proof, with one test per proof for the ownership check at the start. No CI job runs these files (`vitest.macos.ts`); here each is run in a session of its own.
8. **Documents.** README (Prove). PRD FR-PRV-01, SDD §12.4 and SECURITY SC-USE-02 already say "DNS record or well-known file" and "before each Campaign": read again, unchanged. MEMORY.md (D-370 to D-377, D-105 marked as changed, handoff).
9. `npm run check`, `npm run typecheck`, the touched projects' tests, the browser journey. Independent review that reproduces what it reports; corrections test first; Jev on the diff and on the completion claims; PR.

## Found on the way

- **A Campaign can now end with nothing sent** (step 3). The database refuses `completed` without a sent request. New end reason `nothing_sent`, status failed (D-373); tests in `campaign-dns-start.test.ts`.
- **The end's audit sentence** said "(the ownership check included)" for every Campaign. It is read from the request log now (D-374). The scripted engine's requests carry no source, so the file's request is known by its path; a test pins that the stand-in's catalog does not hold that path.
- **The harness's Verify fetcher has its own address answer** (the local target), so a test that moves the host's address moves it for Campaigns only, as before.

