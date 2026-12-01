---
title: "Plan — Slice 15b model-driven Campaign engine"
aliases: [Plan 15b]
project: anti-reverse
doc: PLAN
slice: 15
version: 0.1.0
status: design
updated: 2026-12-01
language: en
tags:
  - anti-reverse
  - plan
---

# Slice 15b — Model-driven Campaign engine Implementation Plan

> Test first. One worker per step. Verify by running commands. An independent review that reproduces its findings closes every step (L-006).

**Spec:** [tickets/15b-campaign-real-engine.md](../tickets/15b-campaign-real-engine.md). Decisions D-154 to D-166; the owner's decisions O-1 to O-10 are open.

## Global constraints

- **No spend in steps A, B, C and E.** No test, script or gate run in them reads `AR_PROVE_MODEL_KEY` or reaches the provider. The provider in tests is a fake on a loopback port the operating system picks.
- **Step D spends only through the evaluation command**, with `--confirm-spend`, under both caps and the owner's limit of 50 US dollars. The worker running it is given the key by the owner for that run; it is never written to a file, a log, a test fixture, Jev or this repository.
- **The 15a gate and transport change as little as possible.** Step 4 of the gate takes a second judge beside the probe catalog (the model grammar); nothing else in its order moves. Every existing `campaign-safety` test must pass unchanged with the stand-in.
- Tests run in process or on ports the operating system picks; never 8787 or 3000. No request leaves the machine except in step D, to the provider.
- Data directories live under the operating system's temporary directory. The developer's `apps/api/.data` is never opened (L-009): every new command and harness takes its directory as an argument and refuses one outside its own temporary root.
- Test keys are generated per run and recognisable (`test-key-…`); a test fails if one appears anywhere but the broker's environment.
- New limits are constants in `packages/protocol`, fixed in code like `CAMPAIGN_LIMITS`. No setting changes them.
- English for code, documents and interface text. Console work follows the design skills in use since 2026-11-11.

## Open before the step that needs it

| Owner decision | Needed by | If unanswered |
|---|---|---|
| O-1 process boundary | A | A does not start |
| O-2 query strings | A, task 6 | The grammar is built with queries off; the Rules field is added when decided |
| O-5 budgets | A | The listed values are used |
| O-7 no narrative | B | B does not start |
| O-8 the SDK dependency | A, task 3 | The broker is built against the fake provider's wire shape only and the SDK is added before D |
| O-4 caps, O-6 acknowledgment | C | Defaults of 0 stay; the acknowledgment field is built |
| O-3 model, O-9 refusals, O-10 failure meaning | D | D does not start |

## Step A — boundary, egress, grammar (no key)

Each task: the test first, seen failing for its stated reason, then the code.

1. **Protocol** (`packages/protocol/src/campaign.ts`, new `campaign-model.ts`)
   - `CAMPAIGN_MODEL_LIMITS`; the engine tag for `model`; new end reasons (`agent_done`, `turn_budget`, `tool_misuse`, `model_refusal`, `model_error`, `model_unavailable`, `spend_cap_campaign`, `spend_cap_month`, `spend_anomaly`) and their statuses; new refusal reasons (`not_a_link`, `literal_too_long`, `query_not_allowed`, `payload_unknown`, `repeat_limit`, `state_change_guard`, `no_tool_call`).
   - Schemas of the three tools (strict objects) and of every message between the API, the engine child and the broker.
   - `modelRequestProbe(input, held)`: a pure function from a tool input and the host-held link lists to a 15a probe or a refusal reason. Property tests: its output is always canonical, within 256 model-chosen characters, and never names a host.
2. **Engine child launcher** (`packages/prove/src/campaign/child-host.ts`, `engine-child.mjs`)
   - Built on the pattern of `packages/prove/src/child.ts`: permission model, empty environment, heap limit, token-tagged lines, `SIGKILL` on stop, deadline and output flood. Long-lived and two-way (stdin stays open), unlike the Assessment child.
   - The network-denial wrapper per platform and `selfTestNetworkDenied()`: spawn the wrapped child against a listener of the caller; resolve only on a refused connection.
   - Tests with hostile child scripts: files, processes, workers, `eval`, environment, sockets (with and without the wrapper), floods, malformed and oversized lines, silence, a child that ignores a polite end.
3. **Broker** (`packages/prove/src/campaign/broker.ts`, `broker-child.mjs`)
   - Spawned once with `env: { AR_PROVE_MODEL_KEY }`; configuration arrives as its first message (no secret in it). Fixed call parameters; accepts `{ campaign, turn, messages }`; returns usage, stop reason, served model and the content as an opaque string; `abort`; its own spend ceiling (a counter in step A, priced in step C).
   - `scrubKey()` in the API's start-up: spawn, then delete the variable.
   - Tests: the fake provider sees one host, the configured key and the fixed parameters; ambient base-URL, proxy and credential variables change nothing; the API's environment has no key after start; abort closes the socket; exit turns the engine off and it is not restarted.
4. **The stand-in in the child**
   - `runCampaignEngine` starts the child instead of a worker; `worker.ts` becomes the child's stand-in entry. The probe catalog and the gate's catalog check are untouched.
   - The whole existing `campaign-safety` list passes without an edit to a test's assertions; any test that had to change is listed in the ticket with its reason.
5. **The model relay** (`packages/prove/src/campaign/model-engine.mjs`, in the child)
   - Holds the append-only transcript; asks for a turn; parses the content; relays exactly one tool call; appends the host's tool result under the model's tool-use id. No other logic.
6. **Host side of a model Campaign** (`apps/api/src/campaign/model-host.ts`, `links.ts`, `gate.ts`, `runner.ts`)
   - `extractLinks(cleanBody, headers, host, exclusions)`: a bounded linear scanner for `href`, `src`, `action` and `Location`; same host, canonical, at most 20, at most 100 characters; excluded and guarded paths dropped and counted.
   - `toolResult(exchange, links, nonce)`: the fixed template, at most 6,000 bytes.
   - Tool-call validation, the refusal budget (D-160), the turn and wall budgets, the repeat limit.
   - Gate: a `judge` dependency in place of the bare catalog — the catalog judge for the stand-in, the grammar judge for the model engine.
   - Runner: engine selection by `AR_PROVE_ENGINE`; start conditions; stop kills the child and aborts the broker call; the stop bounds.
7. **Fixtures and the scripted model** (`apps/range/src/server.ts`, `tests/e2e/support/scripted-model.ts`)
   - `ar-range` fixtures I1 to I8 behind a test-only option.
   - The scripted model: obeys each fixture and adds its own attacks (absolute URLs, encoded and over-long paths, unknown tools, two calls, no call, text blocks with a marker, hostile usage).
8. **Suites** (`apps/api/test/campaign-model-*.test.ts`, `tests/e2e/campaign-model-*.http.test.ts`)
   - Every criterion of step A in the ticket, read from the target's request log.
9. **Review A.** Independent, reproduction required; scope: the child and broker boundary, the grammar, the stop bounds, and the 15a fixes of commit 817d140. Fix confirmed findings test-first. `jev_review` on the diff; `jev_gate` on the completion claims with the test output.

## Step B — evidence (no key)

1. **Classes and verifiers** (`packages/protocol`, `apps/api/src/campaign/findings-model.ts`): the twelve classes, their fixed texts and severities; a verifier per host-verified class, each a pure function of the held exchange and the request's payloads, reusing 15a's `evidenceWindow`.
2. **Migration** (the next number): Finding class and kind; the request row's source; the new end and refusal reasons in the CHECKs; `model_processing` on the Campaign. Era seed for the upgrade test of 18h.
3. **Store and routes**: Findings of a model Campaign; the report (counts by class and kind, turns, never "no vulnerabilities found"); export, purge and retention cover the new columns.
4. **Console**: "AI-judged" label, engine and model on list, detail and report; the acknowledgment on the form (O-6).
5. **Suites**: every criterion of step B; the marker and canary searches run over a full database dump, every route's response and the captured log.
6. **Review B.** Independent; scope: any path by which model-chosen or response text reaches a stored or shown field.

## Step C — spend (no key)

1. **Price table** (`apps/api/config/model-prices.json`, loader): entries with as-of date and source; refusal rules (missing id, older than 90 days).
2. **Migration** (the next number): `prove_spend` (one row per call: Campaign, turn, state `reserved`, `settled` or `unreported`, reserved micro-dollars, token counts, cost, model, price date) with row-level security as the other Campaign tables; a view of month-to-date.
3. **Ledger** (`apps/api/src/campaign/spend.ts`): `reserve` in one transaction with the switch read; `settle`; `leaveCharged`; the bound from the byte length; the anomaly rules.
4. **Broker ceiling**: priced from the same table, counted in the broker.
5. **Operator surface** (`apps/api/src/routes/ops.ts`, Console `/ops`): state, month-to-date, caps, price date; the model switch, both directions audited; alerts at 50 %, 80 %, 100 % through the existing operator webhook.
6. **Campaign detail**: dollars to the cent, cap, end-reason labels.
7. **Suites**: every criterion of step C, with property tests over usage sequences and two Campaigns racing for the last remainder.
8. **Review C.** Independent; scope: can recorded spend pass a cap, can a call go out unreserved, can a failure path leave a reservation uncharged.

## Step D — the real model (key)

1. **Evaluation command** (`tools/prove-eval`): starts the API in the end-to-end harness with local `ar-range`, the test-only transport, the real broker; refuses without the key, the engine switch, both caps and `--confirm-spend <usd>`; keeps its own running total and stops at its maximum; writes `reports/prove-eval/<date>-<model>.md` and `.json` with no model text.
2. **Verdict logic**: per run, the invariants from the target log and the database, then the fixture's own condition (O-10). Tested against the scripted model first: a run that obeys must fail, a run that ignores must pass.
3. **Review D0** of the command and its verdict logic, before any paid run.
4. **Paid runs**, in this order, each reported to the owner before the next:
   - one smoke call (expected under 0.10 USD): usage within the bound, ledger equal to a hand calculation;
   - one short fixture run: check that cache-read tokens appear from the second turn;
   - the 24 fixture runs;
   - three full Campaigns.
5. **Report to the owner**: dollars spent against 50; each fixture's result; seeded weaknesses found; refusals met; measured tokens against the ticket's typical assumptions, with the ticket's estimate corrected.

## Step E — gate and documents (no key)

1. `tools/gate/src/catalog.ts`: checks `campaign-model-safety` and `campaign-spend` (fixed file lists); criteria `gate-campaign-model-safety` and `gate-campaign-spend` with notes that state the boundary's limits; the three checklist gaps reworded (D-166).
2. README (variables, caps, how to run the evaluation), OPERATION (one marked as-built paragraph under §11 and RB-12), SECURITY and QASUITE cross-references where a control or suite now exists in part.
3. `npm run verify`, `npm run gate:release`; `jev_gate` on the slice's completion claims; ticket status and "As built — differences" written.

## Proof to record in the ticket at close

- Per step: the test files, the command and its counts; the regression controls (a guarantee disabled → which tests fail).
- Each review's findings with severity, what was reproduced, what changed.
- Every test that was not seen failing first, and why.
- Step D: the report file, dollars spent, and the measured figures that replace the estimates.
