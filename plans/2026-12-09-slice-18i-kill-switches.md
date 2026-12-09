---
title: "Plan — Slice 18i kill switches"
aliases: [Plan 18i]
project: anti-reverse
doc: PLAN
slice: 18
version: 0.1.0
status: design
updated: 2026-12-09
language: en
tags:
  - anti-reverse
  - plan
---

# Slice 18i — Kill switches Implementation Plan

> Test first. One worker per step, steps in order. Each step ends with its own independent review before the next starts. Verify by running commands.

**Spec:** [tickets/18i-kill-switches.md](../tickets/18i-kill-switches.md). Starts only after the owner has answered the decisions marked "for the owner" (D-197, D-199, D-200, D-201, D-202, D-203, D-206, D-207).

## Global constraints

- Tests run in process or on ports the operating system picks; never 8787 or 3000. No request leaves the machine. No paid call; commands run under `env -u ANTHROPIC_API_KEY -u ANTHROPIC_BASE_URL`.
- Data directories live under the operating system's temporary directory. The developer's `apps/api/.data` and `~/.config/airverse` are never opened. L-009: any test of backup or restore (step E touches `KEY_FILES`) injects its own paths and its harness refuses a target outside its temp directory before the first run.
- `apps/console/tsconfig.json` and `brand/` are not touched; no `next typegen`.
- One migration for the slice, `apps/api/migrations/0049_kill_switches.sql`, written in step A and extended only by later steps of this slice before it is committed; an era seed for every new table (the 18h upgrade test fails without one).
- No npm dependency. Nothing is published. Processes are stopped by the handle that started them, never by name.
- Every new mutating route: one audit entry or a listed reason in `apps/api/test/audit-coverage.test.ts`.

## Steps

### A — Operator chain and the audit gap (≈ 1 day)

Files: `0049_kill_switches.sql` (`ops_audit_entries`, `ops_audit_head`, append-only trigger, owner-only grants), `apps/api/src/ops-audit.ts`, `apps/api/src/routes/ops.ts`, `packages/protocol/src/audit.ts` (operator-chain schemas; new actions reserved for later steps), `apps/api/test/era-seed.ts`.

Tests first (`apps/api/test/ops-audit.test.ts`, `campaign-routes.test.ts`):
1. Lifting the Campaign kill switch writes one operator-chain entry with the reason (red today: none).
2. Throwing it with no Campaign running writes one (red today).
3. Suspend, resume, model disable/enable/clear-anomaly: one entry each.
4. Chain verifies; UPDATE/DELETE refused; a forged row fails `GET /v1/ops/audit/verify`.
5. Tenant key → 401 on `/v1/ops/audit*`.

### B — App safe mode (≈ 1.5 days)

Files: migration (`safe_modes` tenant table with RLS: org, app, environment, since, reason, actor kind, key id), `apps/api/src/stores/safe-mode.ts`, `apps/api/src/bundle.ts` (serve modes: a pure function `servedModes(subject, state)`), `apps/api/src/routes/bundle.ts`, new `apps/api/src/routes/safe-mode.ts` (`PUT /v1/apps/:appId/environments/:environment/safe-mode`, `GET /v1/switches`), operator routes in `ops.ts`, `packages/protocol/src/policy.ts` (optional `safe_mode` member), `packages/protocol/src/switches.ts`.

Tests first:
1. `bundle.test.ts`: `servedModes` turns every rule kind and patch to Monitor, leaves blocks, canaries, allowlist, keys alone; adds `safe_mode`.
2. `safe-mode-routes.test.ts`: 400 without reason; only that App Environment changes; stored Policy unchanged; audit entries both ways; another Organization's key gets 404.
3. `packages/shield-node/test/policy.test.ts`: a bundle with `safe_mode` verifies and applies on the current Shield; a payload with the member removed (what 0.1.0 sees) applies the same decisions.
4. Event marking: Events inside a safe-mode interval read back with `safe_mode: true` (API side, from the interval history — works for every Shield).

### C — Global safe mode and the reminder (≈ 1 day)

Files: migration (`platform_safe_modes` history table — one row per period, only ever lifted — not a singleton; `ops_fanout` outbox, security-definer read for the bundle route), `apps/api/src/switches/fanout.ts` (batched, idempotent, resumed at start), `ops.ts` (`POST /v1/ops/safe-mode/{enable,disable}`), probe exemption via `system_organizations` (if the owner keeps D-201), reminder job beside the retention sweep (alert channels; operator webhook for global).

Tests first:
1. Two Organizations: both App Environments served Monitor; the probe App not.
2. App OR global, both orders of lifting.
3. One `platform.safe_mode.*` entry per Organization each way; fan-out killed after the first batch completes after restart with no duplicate.
4. Reminder: none before 24 h, one a day after (fake clock).
5. `probe/runner.test.ts`: a cycle under global safe mode still records a good SLO-06 sample.

### D — Guard kill switch, API side (≈ 1.5 days)

Files: `apps/api/src/key-files.ts` (`GUARD_CONFIG_KEY_FILE`), `apps/api/src/server.ts` (load or create the key), migration (`guard_switches` tenant table; global level in `platform_switches`), `apps/api/src/routes/attest.ts` (config in challenge; 503 `guard-disabled` on attest; drop integrity under `integrity_off`), `GET /v1/guard-config-key`, admin and operator routes, `bundle.ts` (signature Rules to Monitor while `off`), `packages/protocol/src/attestation.ts` (`GuardConfig` schema, optional `config` in `ChallengeResponseSchema`), `apps/api/src/backup/*`.

Tests first:
1. `attestation.http.test.ts`: challenge carries a config that verifies with the published key; `off` → 403 on attest (503 until step D review M1); `integrity_off` → report dropped, token still issued.
2. Bundle: signature Rules served Monitor while `off`; a request without a token passes a real Shield.
3. `backup.test.ts` / `rollback-rehearsal.test.ts`: the sixth key file is copied, verified, restored (L-009 harness first).
4. A client built from the published 0.1.0 tarball's code path (fakes): token gone after expiry, no further attestation succeeds; load of retries bounded by the limiter (measured, written into the ticket).
5. Audit entries both ways; operator ones in the operator chain and fanned out for global.

### E — Guard 0.2.0 and Shield 0.2.0 (≈ 1 day; no publish)

Files: `packages/guard/src/config.js` (verify Ed25519 over the exact text, domain separation, app, expiry, monotonic `issued_at`), `guard.js` (apply levels; slow config-only challenge while `off`), `index.d.ts` (`configKey`), `packages/shield-node/src/shield.ts` (`stats().safeMode`), versions 0.2.0 per D-130, `tools/sdk` checks, `docs/guard.md`, `docs/shield.md`.

Tests first (`packages/guard/test/config.test.ts`): signed `off` stops signals, integrity and signing at the next handshake; unsigned, forged, other App, expired, older → ignored (TC-GRD-008); back `on` resumes; without `configKey` everything is ignored. `npm run sdk:pack` and `sdk:verify` pass; equivalence check green.

### F — Console and `/ops` (≈ 1.5 days)

Files: `apps/console/src/features/safe-mode/*` (switch with confirmation and reason, banner, top-bar state), `components/decision-chip.tsx` (dashed variant), `app/apps/[appId]/policy/page.tsx`, App detail Guard card, `app/layout.tsx` / `components/app-shell.tsx` (banner, from `GET /v1/switches`), `features/ops/*` (global safe mode, global Guard, operator chain with verify), `features/audit/labels.ts` (new actions), `lib/t.ts` messages. Follows the design skill (D-053).

Tests first: component tests for banner text (what is suspended, who, since, why, Containments still block), confirmation copy (numbers of Rules and patches), dashed chips; the audit label test lists every action. One Playwright journey (`tests/e2e/safe-mode.e2e.ts`): throw, see banner, lift — run once, not in the gate.

### G — Drill, gate, documents (≈ 0.5 day)

Files: `tests/e2e/kill-switch-drill.http.test.ts`, `tools/gate/src/catalog.ts` and tests, `vitest.timing.ts` if the timed test is a bound, README, OPERATION as-built notes (§8, §9, §15), PRD row 18, MEMORY (§4 D-197–D-209, §11 Pending, §12 handoff, §14), the ticket.

Tests first: catalog tests for the new criterion text and the new `sec12-kill-switches` gap (red), then the drill tests listed in the ticket's criteria (the Campaign-kill-lift assertion flips from "no entry" to "one operator-chain entry").

## Verification (each step and at the end)

- `npx vitest run --project api --project gate --project shield-node --project guard --project protocol --project console` and `--project e2e`; `npx tsc -b`; `npx biome check` on changed files.
- `npm run gate:release -- --only kill-switch-drill,campaign-safety,upgrade-local,rollback-local` with a throw-away `AR_GATE_KEY_FILE`; record the drill's added time.
- `jev_gate` on each step's completion claims with the test output; `jev_review` on each step's diff; an independent review per step that reproduces what it reports.

## Size

Seven steps, about 8 working days for one worker plus seven reviews. Largest risk: step D/E (a new key file touches backup — L-009; a new SDK minor). If the owner defers the Guard release, steps D–E shrink to the API side and the 0.1.0 path, and TC-GRD-008 stays open.
