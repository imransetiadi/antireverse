---
title: "Ticket 18i — The kill switches the documents promise"
aliases: [Ticket 18i]
project: anti-reverse
doc: TICKET
slice: 18
version: 0.1.0
status: design
updated: 2026-12-09
language: en
tags:
  - anti-reverse
  - ticket
related:
  - "[[OPERATION]]"
  - "[[SECURITY]]"
  - "[[SDD]]"
  - "[[PRD]]"
  - "[[QASUITE]]"
  - "[[UIUX]]"
  - "[[PERFORMANCE]]"
---

# 18i: The kill switches the documents promise

**What to build:** The three switches the specification names and the code lacks — **App safe mode**, **global safe mode** and the **Guard kill switch** — end to end: API, store, Shield (through the bundle), Guard (through a signed configuration), Console, `/ops`, the audit log, the kill-switch drill and the gate. And the audit gap 18h found: **lifting the Campaign kill switch writes no audit entry**, and several other operator switches leave no tamper-evident record.

**Status:** built, in review (2026-12-17). Steps A–E were built on 2026-12-09; steps F (Console and `/ops`) and G (drill, gate, documents) on 2026-12-17, in a cloud session, after the owner said "approve 1 then 3" to finishing this slice. Guard and Shield 0.2.0 are not published (the owner's act). Chosen by the owner on 2026-12-09. Plan: [plans/2026-12-09-slice-18i-kill-switches.md](../plans/2026-12-09-slice-18i-kill-switches.md).

**Blocked by:** nothing for steps A–D and F–G. Step E changes the published packages `@antireverse/guard` and `@antireverse/shield-node` (a new minor, 0.2.0): building and packing it needs nothing; **publishing it is the owner's act** (D-144, D-145) and is not part of this slice.

**Covers:** glossary "Safe mode", "Kill switch"; OPERATION §6 (Emergency), §8 (first move), §9 RB-01, RB-05, RB-12, RB-16, §12, §15, §19; SDD §9 (Safety), §18 (Bad Guard release); SECURITY TP-13, SC-IAM-03 (in part), SC-LOG-01, SC-LOG-02, SC-KEY-02, §12; PRD story 27, FR-GRD-07, FR-SHD-09, G5, risk row "False positives block real users"; QASUITE TC-GRD-008, TC-CON-004; UIUX §5 (top bar), §8 (Safe-mode banner), §11 (Safe mode state), §13; PERFORMANCE PB-15 / SLO-06.

## Summary (one page)

| Switch | Exists today? | After 18i |
|---|---|---|
| Rule to monitor | Yes (publish) | Unchanged |
| Policy roll back | Yes | Unchanged |
| `AR_SHIELD_DISABLED` / Shield `disabled` | Yes (customer's deployment) | Unchanged |
| **App safe mode** | **No** | One App Environment: every Rule and Virtual patch served as Monitor; thrown by the Organization (admin key) or the operator; applied by every Shield, 0.1.0 included, at its next poll (≤ 6 s at the default 5 s poll; bound 30 s) |
| **Global safe mode** | **No** | Every App Environment of every Organization (the probe Organization excepted, for the owner) the same way; operator only |
| **Guard kill switch** | **No** | Per App (admin key or operator) and global (operator): `off` (whole runtime) or `integrity_off`; Guard 0.2.0 obeys a signed configuration, ignores an unsigned one; pages on Guard 0.1.0 stop at their next re-attest (≤ 5 min); Shield's signature Rules of the App are served as Monitor while Guard is off |
| Campaign kill switch | Yes | Throw **and lift** recorded in a new tamper-evident operator chain |
| Organization suspension (Campaigns) | Yes, audited | Also in the operator chain |
| Model switch, anomaly clear | Yes (`prove_model_events`) | Also in the operator chain |
| `AR_PROVE_CAMPAIGNS` | Yes (service environment) | Unchanged (no API action, no entry) |

Every throw and every lift needs a reason, is audited, and shows in the Console banner and on `/ops`. Safe mode holds until a person lifts it; after 24 h a daily reminder goes out. Size: seven steps (A–G), about 18h's size twice; one migration (0049); one new key file; no npm dependency.

## 1. Inventory

### 1.1 What the documents promise

| # | Switch | Where (quoted) |
|---|---|---|
| S1 | Rule to monitor | OPERATION §8: "stop the harm with the smallest switch that works — rule to monitor → App to safe mode → global safe mode"; §15 "rule to monitor (Console, seconds)"; RB-01 "Set the suspected rule to monitor" |
| S2 | App safe mode | Glossary: "Safe mode: A switch that puts every Rule of an App, or of all Apps, into Monitor mode at once"; OPERATION RB-01 "if unclear, App safe mode"; RB-01 detail step 2 "App safe mode (all rules observe)"; §15 "App safe mode (Console, seconds)"; §12 "Customer-visible switches — safe mode, kill switches — require step-up authentication and can require two approvers (SC-IAM-03)"; §19 "Safe mode, kill switches and rollback exercised in production-like conditions"; UIUX §5 top bar "Safe-mode state", §8 "Safe-mode banner — Persistent, full width, explains what is suspended and who enabled it", §11 "Safe mode — Banner plus dashed decision chips everywhere", §13 "Triage complete: … containment, safe mode" on mobile; MEMORY M-10 "Safe mode returns everything to Monitor at once" |
| S3 | Global safe mode | OPERATION §8 (above); RB-01 step 2 "If several tenants are affected by a platform change: global safe mode and halt the rollout"; PRD §16 risk row "global safe-mode switch"; SECURITY TP-13 "Abuse of kill switches or safe mode to disable protection" |
| S4 | Local Shield switch | OPERATION §15 "local Shield switch by environment variable (customer deploy)" |
| S5 | Guard kill switch | PRD story 27 "a remote kill switch for Guard, so that I can disable it within minutes if it misbehaves"; FR-GRD-07 "Signed remote configuration and kill switch" (M); SDD §9 "A signed remote configuration can disable any collector or the whole runtime within minutes (kill switch)"; SDD §18 "Bad Guard release — Signed kill switch disables collectors; CDN pin to previous version"; OPERATION §6 "Emergency — Kill switch, yank, advisory — runbook RB-05"; RB-05 "Kill switch for Guard collectors"; RB-16 "Per-App Guard kill switch"; §15 "Guard kill switch (minutes)"; QASUITE TC-GRD-008 "Signed kill-switch configuration; then an unsigned one — First applied within 5 min; second ignored"; SECURITY SC-SUP-05 "SDK versions roll out in rings … with a kill switch and a yank procedure"; PRD risk row "kill switch" for the SDK supply chain |
| S6 | Campaign kill switch (global) | Glossary "Kill switch: … or stops a Campaign"; SECURITY SC-AI-04 "kill switch", SC-USE-06 "Global and per-tenant kill switches"; PRD FR-PRV-08; OPERATION RB-12; QASUITE TC-PRV-008 "Kill a running Campaign — Stopped within 60 s", §10 "Kill switch test (TC-PRV-008) is part of every run"; SDD §5 step 5 "Kill conditions — manual stop, window end, target error-rate spike, ownership check failure"; UIUX SCR-09 "kill switch" |
| S7 | Per-tenant Campaign switch | SECURITY SC-USE-06 "per-tenant kill switches"; OPERATION RB-15 "Suspend Prove for the Organization" |
| S8 | Model switch / spend trip | OPERATION §9 RB-12 as built, §11 as built, §14 as built |
| S9 | Policy roll back / pin | OPERATION RB-04 "Re-publish the previous bundle version; pin it"; SDD §18 "one-action rollback"; PRD "every enforcement change reversible in one action" |
| S10 | Feature flag for an exposure path | OPERATION RB-10 "Disable the affected feature path by flag" |
| S11 | Sandbox / Prove account freeze | OPERATION RB-09 "Terminate all sandboxes; freeze the Prove account" |
| S12 | Pause AI jobs | OPERATION RB-11 "Pause non-urgent AI jobs" |
| S13 | Halt a rollout | OPERATION RB-01 "halt rollouts"; SDD §18 "automatic halt on block-rate anomaly" |
| S14 | Signing-key disable | OPERATION RB-06 "Disable the key; activate the standby key" |

SECURITY §12: "Kill switches and rollback were exercised in staging for this release" and "Audit events exist for every new administrative action". SECURITY SC-IAM-03: "using a kill switch … require[s] step-up authentication, [is] audited, and can require a second approver". SC-LOG-02: platform monitoring of "kill-switch use".

### 1.2 What the code has (read 2026-12-09, HEAD d4e967a)

| # | In code? | Where | What it does today | Audit on throw / on lift |
|---|---|---|---|---|
| S1 | Yes | `PUT /v1/apps/:appId/policies/:environment` (`apps/api/src/routes/policies.ts`); Console `apps/[appId]/policy` | A new Policy version with the Rule in Monitor; Shield applies it at its next poll | `policy.publish` (no reason needed) / `policy.rule.promote` (reason required) |
| S2 | **No** | grep for `safe.?mode` finds only the gate catalog note and the drill's header comment | — | — |
| S3 | **No** | as S2 | — | — |
| S4 | Yes | `packages/shield-node/src/shield.ts` (`AR_SHIELD_DISABLED=1`, option `disabled`), read at creation | Shield passes every request and records nothing | None (no API action) |
| S5 | **No** | `packages/guard/src/*` has no remote configuration and no verification key; options are `appId`, `endpoint`, injectables and `integrity: false` | — | — |
| S6 | Yes | `POST /v1/ops/prove/kill`, `…/enable` (`apps/api/src/routes/ops.ts`); `prove_switch` singleton (migration 0039, `prove_switch_set` overwrites `killed`, `changed_at`, `reason`); `/ops` (`apps/console/src/features/ops/prove-switch.tsx`) | Ends every queued/running Campaign, refuses new ones; enable lets new ones start | Throw: `campaign.operator_kill` **only in the chains of Organizations that had a Campaign stopped** — none when nothing ran. Lift: **no entry anywhere**; only `prove_switch` (overwritten by the next change) and the log |
| S7 | Yes | `POST /v1/ops/prove/organizations/:id/suspend`, `…/resume`; `prove_suspensions` | Stops and refuses one Organization's Campaigns | `campaign.operator_suspend` / `campaign.operator_resume` in that Organization's chain (plus `campaign.operator_kill` per stopped Campaign) |
| S8 | Yes | `POST /v1/ops/prove/model/disable`, `…/enable`, `…/clear-anomaly`; `prove_model_events` (append-only, migration 0048) | Stops model spending; ends running model Campaigns | History row in `prove_model_events` both ways (not hash-chained, operator-only); `campaign.operator_kill` per ended Campaign |
| S9 | Yes | `POST /v1/apps/:appId/policies/:environment/rollback` | New version with the earlier Rules | `policy.rollback` (reason) |
| — | Yes | `AR_PROVE_CAMPAIGNS` (service environment, read at start) | Campaigns on/off | None (no API action) |
| S10–S14 | No | — | Belong to a deployed platform (rollouts, sandboxes, a key service) | Out of scope (§6) |

Also checked: no member, role, session, step-up or second-approver concept exists — an Organization acts through admin keys, the operator through `AR_OPS_TOKEN`. Shield has no fail-closed route stance yet (FR-SHD-10 is not built), so safe mode has no fail stance to interact with.

### 1.3 Facts the design rests on

- The API builds and signs the Policy Bundle **on every** `GET /v1/policy-bundle` (`apps/api/src/routes/bundle.ts`); Shield polls every 5 s by default (`packages/shield-node/src/types.ts`) and accepts the same version issued again later (`policy/verify.ts`). A change in what the API serves reaches every Shield at its next poll with no new Policy version — as Containments already do.
- Every bundle Rule kind (`rules`, `signature_rules`, `limit_rules`) and every Virtual patch carries `mode: monitor | enforce`. Containment blocks have no mode.
- "An older Shield strips the field": `@antireverse/shield-node` 0.1.0 is published; it would silently drop a new bundle member.
- `@antireverse/guard` 0.1.0 is published; it calls `POST /v1/attest/challenge` then `POST /v1/attest`, re-attests about a minute before its token expires (token lifetime ≤ 5 min), never throws to the page, and on any failure holds no token and sends requests unsigned. It verifies nothing the API sends.
- The probe Organization (18g, `system_organizations`) publishes an enforced marked block every minute and counts SLO-06 samples from it.

## 2. Design

### 2.1 App safe mode (S2)

- **Scope:** one App Environment (D-199).
- **Who:** the Organization's admin key, `PUT /v1/apps/:appId/environments/:environment/safe-mode` `{ "on": true|false }`; the operator, `POST /v1/ops/safe-mode/apps/:appId/environments/:environment/{enable,disable}` `{ reason }`. A reason both ways (D-209).
- **Effect on Shield:** while on, the bundle for that App Environment is issued with every Rule (plain, signature, limit) and every Virtual patch in Monitor (D-198), plus an optional member `safe_mode: { scope: "app" | "global" | "both", since }` (D-197). Shield 0.1.0 strips the member and applies the Monitor Rules; Shield 0.2.0 reports it in `stats().safeMode` and nothing else changes in its decisions. The stored Policy is not touched: no new version, history and rollback unchanged; lifting serves the stored modes again. Containment blocks keep enforcing (D-198); the banner says so and links to them. Canaries only observe and are unchanged.
- **Propagation:** at the next poll; ≤ 6 s at the default poll, inside PB-15 (p95 ≤ 30 s). The drill measures it once at the default poll interval.
- **Effect on Guard, Harden, Assessments, Campaigns:** none (D-207). Campaigns created while their Target's App Environment is in safe mode, and Events recorded in a safe-mode interval, carry a "safe mode" marker (Campaign detail, Live).
- **Publishing while on:** allowed; the Policy page shows the Rule's stored mode with "served as Monitor — safe mode".
- **Taken back:** by a person only (D-200); the banner shows the age; after 24 h a reminder once a day to the Organization's alert channels.
- **Audit:** `app.safe_mode.enable` / `app.safe_mode.disable` (target `app`, `app_id`, environment in the summary) in the Organization's chain, actor the admin key or the operator. Operator throws also go to the operator chain (2.4).
- **Console:** the App Environment's Policy page gets the switch (confirmation names the App and Environment, states "N enforced Rules and M patches will only observe; K Containments still block"; reason field); a full-width banner on every page of the App while on, saying what is suspended, who, when and why; dashed decision chips (UIUX §11); top-bar "Safe-mode state".

### 2.2 Global safe mode (S3)

- **Who:** operator only (D-199), `POST /v1/ops/safe-mode/{enable,disable}` `{ reason }`; on `/ops`.
- **Scope and effect:** every App Environment of every Organization, as App safe mode. The effective state is App OR global; lifting one leaves the other. The probe Organization is **exempt** (D-201, for the owner): it keeps enforcing its marked block, so SLO-06 keeps being measured and global safe mode pages nobody.
- **Store:** an owner-only history table `platform_safe_modes` — one row per period (since, reason, lifted at, lift reason), added open and only ever lifted, never deleted — not a singleton: closed periods mark the Events recorded inside them (D-207). No tenant reads it directly; the bundle route, the tenant read route and the Event reads go through security-definer functions that answer no period for the probe's Organization (D-201). Global Guard's store is step D's.
- **Tenant visibility:** `GET /v1/switches` (admin key) answers the Organization's effective state: global safe mode, global Guard switch, and its App Environments in safe mode and Apps with Guard off. The Console banner says "Airverse operator" as who.
- **Audit:** operator chain entry, plus one `platform.safe_mode.enable` / `.disable` entry in each affected Organization's chain (D-205), written through an outbox (`ops_fanout`) in batches after the switch commits — the switch takes effect first; the fan-out is retried at start until done, and `/ops` shows it pending.

### 2.3 Guard kill switch (S5)

- **Levels and scope (D-203):** `off` (the whole runtime: no challenge beyond the configuration check, no signals, no integrity report, no signing) or `integrity_off`; per App (admin key: `PUT /v1/apps/:appId/guard-switch` `{ "level": "on" | "integrity_off" | "off" }`; operator: `POST /v1/ops/guard/apps/:appId` `{ level, reason }`) and global (operator: `POST /v1/ops/guard` `{ level, reason }`). Effective level: the stricter of App and global. Per App, not per Environment: Guard's challenge names the App only.
- **Signed configuration (D-202, D-204):** a new Ed25519 key of its own purpose (`guard-config-key.json`, a sixth key file, added to `KEY_FILES`, backup, restore and the rehearsal), public half at `GET /v1/guard-config-key`. The challenge response gains `config`: `{ format: 1, app_id, level, issued_at, not_after (issued_at + 10 min) }` and its signature over the exact text, domain-separated. **Guard 0.2.0** takes a new option `configKey`; without it, or with a configuration that is unsigned, wrongly signed, for another App, expired or older than the one applied, it ignores it (TC-GRD-008). Applied at each handshake (≤ 5 min). An `off` Guard keeps one challenge every 5 min to learn when it is back on; nothing else.
- **Pages on Guard 0.1.0:** while the App's level is `off` the API answers `POST /v1/attest` (not the challenge, so 0.2.0 still gets its configuration) with 403 `guard-disabled` (403, not the 503 first designed: a 5xx counts against SLO-01 and makes the switch look like an outage — step D review M1) (a 0.2.0 Guard that is `off` does not call it; one without `configKey` is treated like 0.1.0); 0.1.0 holds no token after its current one expires (≤ 5 min) and collects and signs nothing. `integrity_off` on 0.1.0: the API drops integrity reports for the App (the browser still hashes; said in the Console).
- **Effect on Shield:** while the App's Guard is `off`, its bundles serve every signature Rule in Monitor, so no request is blocked for lack of a token or signature. Nothing else changes.
- **Effect on Harden, Assessments, Campaigns:** none (D-207).
- **Audit:** `guard.switch.update` (target `app`, levels before and after) in the Organization's chain; operator throws and global changes in the operator chain and fanned out as 2.2.
- **Console:** App detail → Guard card: level, who, since, reason, the switch; banner while not `on`; `/ops`: global level.
- **Release:** step E builds Guard 0.2.0 and Shield 0.2.0 tarballs (`sdk:pack`); publishing is the owner's.

### 2.4 The audit gap and the operator chain (D-205)

- A new append-only, hash-chained **operator chain** (`ops_audit_entries`, `ops_audit_head`, owner-only; same hashing and trigger as the per-Organization chain of migration 0032), readable at `GET /v1/ops/audit` and verifiable at `GET /v1/ops/audit/verify`, shown on `/ops`.
- Every operator switch writes one entry there, **both ways**, in the switch's own transaction: Campaign kill and **enable** (closes the 18h gap), suspend/resume, model disable/enable/clear-anomaly, global and App safe mode by the operator, global and App Guard switch by the operator.
- The Campaign kill keeps its per-affected-Organization `campaign.operator_kill` entries; lifting it affects no Organization's protection and is recorded in the operator chain only. Global safe mode and the global Guard switch change every Organization's protection: fanned out (2.2).
- New audit actions: `app.safe_mode.enable`, `app.safe_mode.disable`, `guard.switch.update`, `platform.safe_mode.enable`, `platform.safe_mode.disable`, `platform.guard.update`. The route-table coverage test (`apps/api/test/audit-coverage.test.ts`) covers every new route.

### 2.5 Step-up and two approvers (D-206)

Not built: there are no people, sessions or roles to step up. Every throw and lift requires a reason; the Console asks for a typed confirmation naming the App Environment (or "all Apps"). SC-IAM-03 and TC-CON-005 stay open and the gate says so.

## 3. Decisions

Proposed numbers D-197 to D-209; recorded in MEMORY §4 once the owner approves. One Jev call each (`jev_decide`, 2026-12-09).

| # | Decision | Jev | Owner? |
|---|---|---|---|
| D-197 | Safe mode reaches Shield by the API serving Monitor modes, plus an optional informational `safe_mode` member a newer Shield reports | `compile_plus_flag` 0.74, confidence **0.69**; no requirement contradicted. Rejected: compile only 0.23 (Shield cannot report it), bundle flag only 0.00 (0.1.0 strips it — would silently not apply) | Owner approved 2026-12-09 |
| D-198 | Safe mode covers every Rule and every Virtual patch; Containments keep enforcing | `rules_and_patches` 0.85, confidence 0.82. Rejected: rules only 0.02, everything 0.09 | Kept; scope note for the owner |
| D-199 | App safe mode per App Environment, by admin key or operator; global by operator only | `appenv_admin_and_operator_global_operator` 0.87, confidence 0.85 | Owner approved 2026-12-09 |
| D-200 | Safe mode holds until a person lifts it; daily reminder after 24 h | `until_lifted_with_reminder` 1.00, confidence 1.00. Rejected: mandatory expiry (would re-enforce without a person) | Owner approved 2026-12-09 |
| D-201 | Global safe mode exempts the probe Organization | `exempt_probe` 0.51, confidence **0.41**; Jev marked "causes no page by itself" contradicted for it, and gave `none` 0.24. **I disagree with that check**: exempting keeps the probe's own block enforced, so safe mode cannot produce bad SLO-06 samples; only a real propagation failure would page. Alternative: include it and record no sample while global safe mode holds (`include_and_skip_samples` 0.09: SLO-06 then unmeasured during the incident) | Owner approved 2026-12-09 |
| D-202 | Guard kill switch = a signed configuration in the challenge response (Guard 0.2.0), plus refusing attestation for 0.1.0 pages, plus signature Rules served as Monitor while Guard is off | `signed_config_in_challenge` 0.92, confidence 0.91. Rejected: server-side only (unsigned, fails TC-GRD-008), a separate endpoint 0.03, defer 0.02 | Owner approved 2026-12-09 |
| D-203 | Guard levels `off` and `integrity_off`; per App and global | `app_and_global_whole_or_integrity` 0.71, confidence **0.66**. Alternative: any subset of collectors 0.20 | Owner approved 2026-12-09 |
| D-204 | A new key of its own purpose signs the Guard configuration | `new_config_key` 0.98, confidence 0.98 (SC-KEY-02) | No |
| D-205 | An operator hash chain for every operator switch both ways, plus entries in each affected Organization's chain for switches that change its protection | `operator_chain_plus_affected_orgs` 0.97, confidence 0.96 | No |
| D-206 | Step-up and two approvers out of scope; reason and typed confirmation instead | `out_of_scope_reason_and_phrase` 0.86, confidence 0.83. Alternative: build members first 0.13 | Owner approved 2026-12-09 |
| D-207 | Safe mode and the Guard switch do not change Harden, Assessments or Campaigns; results recorded during safe mode are marked | `no_effect_label` 0.90, confidence 0.88 | Owner approved 2026-12-09 |
| D-208 | Extend the existing drill file; same check and criterion; `sec12-kill-switches` keeps no check | `extend_drill_file` 0.81, confidence **0.77** (technical, under 0.8, no requirement contradicted) | Kept, flagged |
| D-209 | A reason is required to throw and to lift, admin key and operator alike (unlike rule-to-monitor) | `reason_both_ways` 0.92, confidence 0.90 | No |

## 4. Acceptance criteria

Test first: each line below has a failing test, seen failing, before the code.

**Audit gap and operator chain (step A)**
- [x] Lifting the Campaign kill switch writes an operator-chain entry with the reason; throwing it writes one even when no Campaign ran.
- [x] Suspend, resume, model disable/enable/clear-anomaly each write one operator-chain entry.
- [x] The operator chain verifies; altering or deleting a row is refused by the trigger, and a forged row fails verification.
- [x] `GET /v1/ops/audit` and `/verify` need the operator token; tenant keys get 401.

**App safe mode (step B)**
- [x] Without a reason: 400, nothing changes. With one: the bundle of that App Environment serves every Rule and patch in Monitor, and only that App Environment.
- [x] The stored Policy is unchanged (same version, same modes); lifting serves the stored modes again.
- [x] A real Shield (current code, and the bundle shape 0.1.0 reads) stops blocking at its next poll and blocks again after the lift; measured once at the default poll, within 30 s.
- [x] Containment blocks keep blocking during safe mode.
- [x] Throw and lift each write one entry in the Organization's chain; another Organization sees nothing; the operator's throw also writes an operator-chain entry.
- [x] `GET /v1/switches` shows it; Events recorded during it are marked.

**Global safe mode (step C)**
- [x] Operator only; every App Environment of every Organization serves Monitor; the probe Organization (if the owner keeps D-201) does not.
- [x] App OR global: lifting one keeps the other.
- [x] Each affected Organization's chain gets one entry each way; a fan-out cut half-way completes after a restart without duplicates.

**Guard kill switch (steps D, E)**
- [x] The challenge response carries the signed configuration; the API refuses `POST /v1/attest` from a 0.1.0 Guard of an `off` App with 403 and drops integrity reports under `integrity_off`.
- [x] Signature Rules of an `off` App are served as Monitor; a request without a token is not blocked.
- [x] Guard 0.2.0 (fakes, Vitest): a signed `off` stops every collector and signing at the next handshake; an unsigned, forged, other-App, expired or older configuration is ignored (TC-GRD-008); `on` resumes.
- [ ] A Guard 0.1.0 page (the published tarball, under fakes) holds no token after its current one expires.
- [x] The new key file is in `KEY_FILES`; backup, restore and the rollback rehearsal cover it.
- [x] Throw and lift audited as 2.3.
  - Step D, measured (`tests/e2e/guard-switch.http.test.ts`, a 0.1.0 Guard of an `off` App retrying 80 times from one address): 104 requests reached the API — 24 challenges answered, 24 attestations refused with 403 (503 before review M1), 56 challenges refused with 429 — and 58 answered within the minute, under the limiter's 60 per caller prefix. Since review M2 the requests of an `off` App do not count against its 600 per minute, so the per-prefix limit alone bounds each caller, and pages handshake at once when Guard is on again. The 0.1.0 client of that test is the workspace source, identical to the published 0.1.0 (`git diff bf1767a -- packages/guard/src` is empty), not the tarball: the box above stays open until the owner accepts that or step E loads the tarball.

**Console and `/ops` (step F)**
- [ ] Switch, confirmation, banner and dashed chips for App safe mode; Guard card; `/ops` cards for global safe mode, global Guard, operator chain. Component tests and one Playwright journey (not in the gate).
  - Built on 2026-12-17, except the "safe mode" marker on Events in Live: the API marks them (`safe_mode: true`) but the Console does not show it yet, and the dashed "served as Monitor" mark is on the Policy page only (review L4). The box stays open for that.

**Drill, gate, documents (step G)**
- [x] `tests/e2e/kill-switch-drill.http.test.ts` gains: App safe mode on/off at a real Shield (one at the default poll, timed), global safe mode on/off across two Organizations, the Guard switch on/off with a fake page Guard over HTTP (0.2.0 obeys, an unsigned config is ignored, a 0.1.0-shaped client gets 403) — as built, 0.2.0 ignores both a configuration rewritten after signing and one with its signature removed, and the 0.1.0 client is the released source, and the Campaign-kill lift's operator-chain entry (replacing today's "lifting adds no entry" assertion).
- [x] `gate-kill-switch-drill`: text names the new switches; the note "App safe mode, global safe mode and the Guard kill switch do not exist in code yet" and the note "Lifting the Campaign kill switch writes no audit entry" are removed; catalog tests updated first.
- [x] `sec12-kill-switches` keeps `checks: []`; its gap becomes: "there is no staging environment to exercise them in, and nothing records an exercise per release; locally every switch is thrown and taken back by gate-kill-switch-drill (with gate-campaign-safety) and the data rollback is rehearsed by gate-rollback-local; step-up and two approvers (SC-IAM-03) do not exist".
- [x] OPERATION §8, §9 RB-01/RB-05/RB-12/RB-16, §15 get as-built notes; README (switches, commands); PRD row 18; this ticket's As built and Proof.

## 5. Out of scope

- Publishing Guard or Shield 0.2.0 (the owner's act), a CDN pin and SDK yank (RB-05's other two steps).
- Step-up authentication, two approvers, members and roles (SC-IAM-03, TC-CON-005).
- Staging, production-like exercise (OPERATION §19), and per-release records of drills.
- Percentage rollout and automatic halt on block-rate anomaly (S13), fail-closed per route (FR-SHD-10).
- Feature flags for exposure paths, sandbox freeze, AI-job pause, signing-key disable (S10–S12, S14).
- Per-signal Guard switches beyond `off` / `integrity_off`; native Guard runtimes.
- A push channel to Shield (polling stays).
- Changing what the existing Campaign, suspension and model switches do (only their records change).

## 6. Honest limits (known before building)

- Shield 0.1.0 applies safe mode but cannot say so; only the API's record shows it.
- Guard 0.1.0 can be stopped only by refusing it a token; its integrity collector cannot be stopped in the browser.
- A Guard 0.2.0 configured without `configKey` ignores the configuration and is stopped like 0.1.0, by the 403 on `POST /v1/attest`.
- Guard 0.1.0 tries again on its next use after a 403; the attestation rate limiter bounds the load, which step D measures.
- Global safe mode's fan-out is not atomic with the switch; the switch is.
- From the step D review, for step E (Guard 0.2.0) and step G (operator documents); no code in step D:
  - L2 (step E): a captured `off` configuration stays valid for its 600 s and is not bound to a page: replayed to another page of the same App within that time, it turns that page's Guard off too. A client whose clock is more than 10 minutes off ignores every configuration. Step E should judge expiry relative to the moment the configuration was received (and the challenge it came with), not the client's wall clock alone. **As built in step E (D-213):** each challenge request of Guard 0.2.0 carries a fresh random `config_nonce` (128 bits) that the API signs into the configuration, and Guard applies only a configuration carrying its own value; a challenge without one (Guard 0.1.0) gets no configuration. Freshness is judged against the challenge's own time (its `expires_at` less 60 s; `issued_at` within 5 s of it, `not_after` after it), never the page's wall clock, and an applied level holds at most 600 s from receipt. The real bound: a captured configuration cannot be replayed to another page or a later request; a party between a page and the API can delay or drop the answer to that page's own request (rewriting its times), so the page obeys a level the API had at some moment after the page asked, for at most 600 s from receipt, and nobody without the key can make it obey a level the API never gave.
  - U1 (step G, operator documents): under `integrity_off` a Guard 0.1.0 page is answered as usual and believes its integrity report was delivered; it will not report again for 24 hours, and it still hashes the files. Lifting `integrity_off` therefore does not bring reports back from pages that already sent one.

## 7. As built: steps F and G (2026-12-17)

**Step F, the Console and `/ops`.**
- API client (`apps/console/src/lib/api.ts`): `getSwitches`, `setAppSafeMode`, `setGuardSwitch` (admin key or member, reason in `X-Airverse-Reason`), and the operator's `getOpsSafeMode`, `setGlobalSafeMode`, `getOpsGuard`, `setGlobalGuard`, `listOpsAudit`, `verifyOpsAudit` (operator token, reason in the body).
- Server Actions: `setSafeModeAction` (Environment typed exactly to throw, reason both ways, the operator's hold named), `setGuardSwitchAction`, and on `/ops` `opsSwitchAction` (`all Apps` typed to throw global safe mode or set the global Guard level to anything but `on`).
- `features/switches/`: the banner above the top bar on every page of an App (each of its App Environments in safe mode, global safe mode, its Guard level when not on — who, since when, for how long, why, and that Containment blocks still block, with links), the top-bar state, and on the Apps page a summary for the Organization. The safe-mode switch on the Policy page states "N enforced Rules and M enforced virtual patches will only observe; K Containment blocks still block". Rules keep their stored mode and an enforced one is marked "Served as Monitor — safe mode", dashed. The Guard card is on the App's Set-up page (`#guard`). A switch the operator holds shows who can lift it and no form.
- `/ops`: *Kill switches* with global safe mode and the global Guard level (fan-outs pending and failed), and the operator chain with its verification. An API without these routes (404) shows nothing of them.
- If the switches cannot be read, a page renders without the banner. They are read once more per App page.

**Step G, drill, gate and documents.**
- The drill (`tests/e2e/kill-switch-drill.http.test.ts`) gains App safe mode at a real Shield (a 400 without a reason; the stored Policy unchanged; `stats().safeMode`; one entry each way), one App timed at the default 5 s poll, global safe mode across two Organizations (an admin key refused; App OR global; one fanned-out entry each way in each chain; the operator chain), and the Guard kill switch with Guard 0.2.0 (a configuration rewritten to say `off` while the App is on is ignored; a signed `off` stops it after one challenge) and the published 0.1.0 (403 on `/v1/attest` while off; both attest again on). The Campaign-kill lift now asserts its operator-chain entry.
- Gate catalog: the check title, `gate-kill-switch-drill` text and notes, and the `sec12-kill-switches` gap as the criteria above. `matrix.test.ts` counts the new test names.
- README *Kill switches*, OPERATION §8, §9, §15 as-built notes, PRD row 18.

**Independent review (2026-12-17, one pass, 12 findings, each reproduced by the reviewer).** Fixed test-first: the confirmation said "the Rules and virtual patches still block" when the counts could not be read (M2); the Apps page hid Apps whose own Guard is off (L5); the drill's global case depended on test order (L12) and did not check that its forged configuration was really rewritten (L7; an unsigned case was added). Fixed in wording: the Proof's type-check claim was wrong (a mock in `ops-probes.test.tsx` passed one argument, M1); the gate texts and README claimed every switch is drilled, when the global Guard level, the operator's throws for one App, `integrity_off`, the model switch and the probe exemption are covered by API tests only; they are now named (M3); README said every switch needs a reason (L6). Also fixed: a Campaign-specific error on the global switches (L8), the `all Apps` field's auto-capitalisation (L9), and stale errors after a change on the Guard card and `/ops` (both keyed now, L11; not seen in a browser). Left open: the Live marker (L4, box above); no typed confirmation to turn one App's Guard off (L10: §2.5 names safe mode and "all Apps"; a choice for the owner).

**Limits found while building F and G.**
- U1 (above) is unchanged. Under `integrity_off`, a Guard 0.1.0 page believes its report was delivered and does not report again for 24 hours, so lifting `integrity_off` does not bring reports back from those pages at once.
- The 0.1.0 Guard of the drill and of `guard-switch.http.test.ts` is the source of the released commit taken from git, not the tarball. The second box under steps D and E stays open until the owner accepts that.
- Not run by a model or a person: the Console screens were checked by component tests and one browser journey, not looked at by a person.
- The cloud session had no Jev (CLAUDE.md Rule 1). The owner chose this work; Jev's gate and review were not run.

## 8. Proof (steps F and G, 2026-12-17, Linux cloud container, Node 22.23)

- `npx vitest run --project console`: 1,933 passed after the review (new: `switches-api` 9, `switches-actions` 9, `switches-components` 21, `/ops` 3).
- `npx vitest run --project e2e tests/e2e/kill-switch-drill.http.test.ts`: 11 passed; "App safe mode applied at the default poll in 5,886 ms" and, on a second run, 5,895 ms (PB-15: within 30 s).
- Browser journeys with the container's Chromium (`executablePath` set outside the repository): 28 of 29 passed, including the new `safe-mode.e2e.ts`. `clone-beacon.e2e.ts` launches its own browser at Playwright's pinned path, which this container does not have; that is not a code failure.
- `npx vitest run --project gate`, file by file: `catalog`, `cli`, `checks`, `gate`, `load`, `matrix`, `parsers`, `sign`, `skill-airverse-setup`, `verdict` and `run` passed. Two failures were not caused by this change and fail the same way here without it: `review.test.ts` (a test of a macOS path that differs only in case) and `timing.test.ts` (ended by SIGUSR1 in this container).
- `npx tsc -p apps/console/tsconfig.json --noEmit` (after `next typegen`, whose output is not committed): no error after the review's fix (the first claim here was wrong: one test mock had a type error). `npx tsc -b`: no error. `npx biome check apps/console`: clean.

**Follow-up: Live marker and typed confirmation for one App's Guard off (2026-12-18)**
- Review L4 closed: an Event with `safe_mode: true` shows a dashed "Safe mode" mark in its Decision cell, in Live and in an Incident's evidence (both use `EventRow`). Test: `switches-components.test.tsx`.
- Review L10 closed. Decision (Jev `type_app_id_for_off` 0.97, confidence 0.96, no requirement contradicted; rejected: the word "off" 0.00, App id for every level below on 0.02, reason only 0.00; the owner had approved a typed confirmation as a follow-up): choosing level `off` for one App needs the App id typed exactly (not trimmed, not folded) in the Console; `integrity_off` and `on` need the reason only. The Console checks it; the API is unchanged and does not require the phrase. Test: `switches-actions.test.ts`, `switches-components.test.tsx`.
- Jev was reached from the cloud session by running its stdio server with `NODE_USE_ENV_PROXY=1` and host `api.typesafe.ai` allowed; the `mcp__jev__*` tools were not loaded in the session.
