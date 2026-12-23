// The release-gate catalog (slice 18e): one entry per checklist line of QASUITE §16 (release exit criteria) and
// SECURITY §12 (release security gate). Each entry lists the checks that run today, the parts that cannot be checked
// yet (with the reason and the slice expected to add the check), and the entries it requires. A test reads both
// documents and fails on a line without an entry, or an entry without a line.

import { checklist } from "./docs.ts";

export const CHECKS = {
  verify: {
    title: "Lint, types, unit, integration and HTTP e2e tests (npm run verify)",
    slow: true,
    online: false,
  },
  "e2e-browser": {
    title: "Playwright browser journeys, with the accessibility checks of every Console page (npm run e2e)",
    slow: true,
    online: false,
  },
  "matrix-audit": {
    title: "Audit-coverage matrix (every administrative route writes an audit entry)",
    slow: false,
    online: false,
  },
  "matrix-tenant": { title: "Cross-tenant isolation tests", slow: false, online: false },
  "matrix-authz": { title: "Authorization tests (key kinds, 401/403)", slow: false, online: false },
  "matrix-privacy": {
    title: "Privacy schema tests (Event allowlist, nothing else leaves or is stored)",
    slow: false,
    online: false,
  },
  "rrs-stand-in": {
    title: "Stand-in RRS regression: the slice-13 RRS gate on the reference Build at the recorded baseline (D-097)",
    slow: false,
    online: false,
  },
  "detection-targets": {
    title: "Detection replay: recall at least 95 % and false positives at most 0.1 %, per rule pack (slice 33a)",
    slow: false,
    online: false,
  },
  "detection-regression": {
    title: "Detection replay: recall and false positives as in the recorded baseline (slice 33a)",
    slow: false,
    online: false,
  },
  "campaign-safety": {
    title:
      "Pentest Campaign safety: the request gate, the pinned transport, the scope-escape and kill-switch suite and the never-destructive suite (slice 15a)",
    slow: false,
    online: false,
  },
  "campaign-model-safety": {
    title:
      "Model-driven Campaign engine, boundary: the relay, the broker, the host's grammar and conversation, Findings and the injection fixtures against a scripted model (slice 15b); no real model",
    slow: false,
    online: false,
  },
  "campaign-spend": {
    title:
      "Model-driven Campaign engine, spend: money arithmetic, the price table, the ledger and its three caps, anomalies and the operator's switches against a fake provider (slice 15b); no model call",
    slow: false,
    online: false,
  },
  "upgrade-local": {
    title:
      "Local schema upgrade: a database seeded at every migration prefix is upgraded to the head (slice 18h); not an SDK upgrade",
    slow: false,
    online: false,
  },
  "rollback-local": {
    title:
      "Local rollback rehearsal: the backup and restore commands, and backup, upgrade, restore, serve on one data directory (slice 18h); not staging",
    slow: false,
    online: false,
  },
  "kill-switch-drill": {
    title:
      "Local kill-switch drill: the kill switches thrown and taken back over HTTP, with what the API records of each (slices 18h, 18i); not staging",
    slow: false,
    online: false,
  },
  "sdk-reproducible": {
    title:
      "Local SDK build: the compiled shape of the four packages, and two clean builds packed byte for byte the same (slice 23); on one machine, not a release",
    slow: false,
    online: false,
  },
  "sdk-install-smoke": {
    title:
      "Local SDK install: the tarballs installed by npm into an empty project against a loopback registry and run on plain Node (slice 23); not the public registry",
    slow: false,
    online: false,
  },
  "sdk-equivalence": {
    title:
      "Local SDK equivalence: the suites of protocol, shield-node and harden on the compiled output, test by test as on the source (slice 23)",
    slow: false,
    online: false,
  },
  "sdk-sbom-allowlist": {
    title:
      "Local SDK dependencies: a CycloneDX bill of materials per package from the lockfile, and the runtime closure against the committed allowlist (slice 23)",
    slow: false,
    online: false,
  },
  "sdk-signed-manifest": {
    title:
      "Local SDK manifest: sizes and SHA-256 of every tarball and bill of materials, signed with the local key, and sdk:verify (slice 23); a local signature, not provenance",
    slow: false,
    online: false,
  },
  "sdk-upgrade": {
    title:
      "SDK upgrade: every released Shield and Guard version (from the release records) against this API: signed Policy applied, attestation, signed request, Events (slice 28f); and Shield, Guard and Harden of this checkout against the API of the newest release (slice 45); source of the released commit, not the registry tarball",
    slow: false,
    online: false,
  },
  "bench-shield": { title: "Shield overhead bench against PB-01 and PB-02", slow: true, online: false },
  "load-smoke": {
    title: "Local load smoke of the API against PB-21, SLO-02 and SLO-01 (client-side percentiles)",
    slow: false,
    online: false,
  },
  "npm-audit": { title: "npm audit: no High or Critical dependency vulnerability", slow: false, online: true },
  "security-scans": {
    title:
      "Security scans of CI on this commit: secrets in the git history, static analysis of our code, vulnerabilities of the two images (slice 31a); read from GitHub, not run here",
    slow: false,
    online: true,
  },
} as const satisfies Record<string, { title: string; slow: boolean; online: boolean }>;

export type CheckId = keyof typeof CHECKS;
export const CHECK_IDS = Object.keys(CHECKS) as CheckId[];

export interface Gap {
  /** Why this part cannot be checked yet. */
  reason: string;
  /** The slice expected to add the check (PRD §18), or `unplanned`. */
  slice: string;
}

export interface Criterion {
  id: string;
  title: string;
  /** A checklist line of QASUITE §16 or SECURITY §12, or (doc `gate`) a criterion of the gate's own. */
  source: { doc: "QASUITE.md" | "SECURITY.md" | "gate"; section: string; text: string };
  checks: string[];
  gaps: Gap[];
  /** Other criteria this one includes (QASUITE "Security release gate complete"). */
  requires: string[];
  /** Facts the report shows beside the criterion without changing its state. */
  notes?: string[];
  /** The gate's own consistency check: shown and able to block, never counted as a checkable criterion that passed. */
  integrity?: true;
}

export const SOURCES = [
  { doc: "QASUITE.md", section: "16" },
  { doc: "SECURITY.md", section: "12" },
] as const;

const qa = (text: string) => ({ doc: "QASUITE.md", section: "16", text }) as const;
const sec = (text: string) => ({ doc: "SECURITY.md", section: "12", text }) as const;

export const CRITERIA: readonly Criterion[] = [
  {
    id: "qa16-gates",
    title: "Quality gates G0–G4",
    source: qa("Gates G0–G4 green on the release candidate."),
    checks: ["verify", "e2e-browser", "matrix-tenant", "matrix-authz", "security-scans", "bench-shield", "load-smoke"],
    gaps: [
      {
        reason:
          "G0–G4 also need a scan of the Dockerfile and the compose file, the equivalence corpus, passes with a screen reader, a compatibility matrix of browsers, of minified bundles and of Next.js, RRS at T2 and T3, a staging Pentest Campaign, a chaos subset, AI evaluations and a full load test; none has a runner yet. Fuzzing runs on every pull request and every night (.github/workflows/fuzz.yml), and so does the compatibility matrix of systems, Node lines, Express and bundlers (compatibility.yml, on pull requests that touch the SDK); the gate does not read the night's results",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "qa16-resistance",
    title: "TC-PRV-006 thresholds",
    source: qa("TC-PRV-006 thresholds met; no Objective regressed by a tier."),
    checks: [],
    gaps: [
      {
        reason:
          "TC-PRV-006 needs a real AI agent: real assessments wait for the owner's model provider key and spend caps (D-067); only the stand-in runs locally, and its score is tracked against a baseline instead (gate-rrs-regression, D-097)",
        slice: "unplanned",
      },
      {
        reason: "'no Objective regressed by a tier' needs the previous release's Assessment results; none are kept",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "qa16-detection",
    title: "Detection recall and false positives",
    source: qa("Detection recall ≥ 95 % and false positives ≤ 0.1 % per rule pack."),
    checks: ["detection-targets"],
    gaps: [],
    requires: [],
  },
  {
    id: "qa16-real-browser",
    title: "Real-browser corpus trusted",
    source: qa("Real-browser corpus ≥ 99.9 % `trusted`."),
    checks: [],
    gaps: [{ reason: "no real-browser corpus or device farm runs Guard attestation at scale", slice: "unplanned" }],
    requires: [],
  },
  {
    id: "qa16-performance",
    title: "Performance budgets",
    source: qa("All performance budgets met; no unaccepted regression."),
    checks: ["bench-shield", "load-smoke"],
    gaps: [
      {
        reason:
          "only PB-01, PB-02, PB-21, SLO-01 and SLO-02 are measured here; PB-13 and PB-15 are timed by the API's synthetic probes (AR_PROBES=1, slice 18g) inside one running instance against one local Shield, without load and not run by this gate, which is not the budget's measurement; PB-03–PB-20 and PB-22 need Redis, browsers, mobile profiles, the pipeline under load or the Harden corpus, and regressions need a stored baseline",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "qa16-defects",
    title: "No open S1/S2, no new High/Critical pentest Finding",
    source: qa("No open S1 or S2; no new High or Critical Finding from TS-PENTEST."),
    checks: [],
    gaps: [
      { reason: "defects are not tracked in a system the gate can read", slice: "unplanned" },
      {
        reason:
          "TS-PENTEST needs a Campaign with a real engine against a staging target, and there is no staging target: the model engine of slice 15b runs a real model only in its evaluation harness against the local ar-range, never through the production path. Proven at zero cost, by the gate: gate-campaign-safety, gate-campaign-model-safety (a scripted model obeying every injection fixture sends nothing outside GET and HEAD, the grammar, the Campaign's host and its Rules, and no model text is stored) and gate-campaign-spend (no model call unreserved, no cap passed). The last evaluation's three full Campaigns (2026-12-04, claude-opus-5-5) found 2 of the 6 seeded weaknesses of ar-range (RW-01 missing security headers, RW-03 admin data without authentication); its reports are in the owner's data directories ($HOME/airverse-model-eval…), summarised in MEMORY.md and ticket 15b; the evaluation of 2026-12-03/04 cost about 4.8 USD in all (three data directories: 0.009451 + 1.48 + 1.549059 + 1.725789 USD by the ledger)",
        slice: "15b",
      },
    ],
    requires: [],
  },
  {
    id: "qa16-security-gate",
    title: "Security release gate complete",
    source: qa("Security release gate (SECURITY.md §12) complete."),
    checks: [],
    gaps: [],
    requires: [
      "sec12-threat-model",
      "sec12-vulnerabilities",
      "sec12-isolation",
      "sec12-sdk-artifacts",
      "sec12-rrs-pentest",
      "sec12-prompt-injection",
      "sec12-kill-switches",
      "sec12-audit-events",
    ],
  },
  {
    id: "qa16-upgrade",
    title: "Upgrade path from every SDK minor",
    source: qa("Upgrade path tested from every supported SDK minor."),
    checks: ["sdk-upgrade"],
    gaps: [],
    requires: [],
    notes: [
      "Every released version has a record in releases/<version>/: the check runs each against this checkout's API, so a new release joins by itself. The code that runs is the source of the released commit from git, not the tarball from the registry; the tarball's bytes are checked by the release record (record-check --online), not here.",
      "Supported minors are taken to be every released one; no older-support policy exists. Guard and Shield are tested together at one version at a time, not mixed across minors. The other order, new packages with an API that is not upgraded yet, is tried with the newest release only (slice 45). The database schema's own upgrade is gate-upgrade-local.",
    ],
  },
  {
    id: "qa16-rollback",
    title: "Rollback rehearsed",
    source: qa("Rollback rehearsed."),
    checks: [],
    gaps: [
      {
        reason:
          "there is no staging deployment to rehearse a rollback on, and no build of a previous version to roll back to; locally the data rollback is rehearsed — backup, upgrade, restore, serve on one data directory (gate-rollback-local, slice 18h) — while the previous version's code on the upgraded schema, the one-command rollback of a deployment and the automatic rollback after failed probes are not",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-threat-model",
    title: "Threat model updated",
    source: sec("Threat model updated for every changed trust boundary."),
    checks: [],
    gaps: [
      {
        reason: "a human review of SECURITY §4–§6 against the release's changes; not machine-checkable",
        slice: "unplanned",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-vulnerabilities",
    title: "No open Critical/High vulnerability",
    source: sec("No open Critical or High vulnerability in code, dependencies or images."),
    checks: ["npm-audit", "security-scans"],
    gaps: [
      {
        reason:
          "a High or Critical vulnerability of an image that has no published fix, and one that nobody has rated yet, is listed by the image scan and does not fail it: a person reads the list in the run's summary and decides whether the release can carry it",
        slice: "unplanned",
      },
    ],
    notes: [
      "The findings a person accepted, each with its reason, are in tools/gate/baselines/scan-accepted.json; static analysis fails from severity 7.0 (High) and lists what is lower.",
    ],
    requires: [],
  },
  {
    id: "sec12-isolation",
    title: "Cross-tenant, authorization and privacy tests",
    source: sec("Cross-tenant matrix, authorization matrix and privacy schema tests pass."),
    checks: ["matrix-tenant", "matrix-authz", "matrix-privacy"],
    gaps: [],
    requires: [],
  },
  {
    id: "sec12-sdk-artifacts",
    title: "SDK artifacts reproducible and signed",
    source: sec("SDK artifacts are reproducible, signed and carry provenance and a bill of materials."),
    checks: [],
    gaps: [
      {
        reason:
          "version 0.1.0 of Shield, Guard and Harden was published by the owner by hand on 2026-11-28 from a clean checkout, with a manifest signed by the owner's local key and recorded in releases/0.1.0 — but no protected pipeline in CI builds a release, nothing attests provenance and no two people approve one; locally the four packages are built, packed reproducibly, installed and run, compared with their source, given a bill of materials and listed in a manifest signed with the local key (gate-sdk-artifacts-local, slice 23) — a signature by whoever holds that key on one machine, which is not the signature and provenance of a release",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-rrs-pentest",
    title: "Own Builds pass the RRS gate; no new High pentest Finding",
    source: sec("Our own Builds pass the RRS gate; no new High Finding from the staging Pentest Campaign."),
    checks: [],
    gaps: [
      {
        reason:
          "the RRS gate's thresholds need a real AI agent (D-097); the stand-in's score is tracked against a baseline instead (gate-rrs-regression)",
        slice: "unplanned",
      },
      {
        reason:
          "the staging Pentest Campaign needs a real engine and a staging target, and there is no staging target: the model engine of slice 15b runs a real model only in its evaluation harness against the local ar-range, and the stand-in's Findings say nothing about real exposure. Proven at zero cost, by the gate: gate-campaign-safety, gate-campaign-model-safety (a scripted model obeying every injection fixture sends nothing outside GET and HEAD, the grammar, the Campaign's host and its Rules, and no model text is stored) and gate-campaign-spend (no model call unreserved, no cap passed). The last evaluation's three full Campaigns (2026-12-04, claude-opus-5-5) found 2 of the 6 seeded weaknesses of ar-range (RW-01 missing security headers, RW-03 admin data without authentication); its reports are in the owner's data directories ($HOME/airverse-model-eval…), summarised in MEMORY.md and ticket 15b; the evaluation of 2026-12-03/04 cost about 4.8 USD in all (three data directories: 0.009451 + 1.48 + 1.549059 + 1.725789 USD by the ledger)",
        slice: "15b",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-prompt-injection",
    title: "Prompt-injection evaluations",
    source: sec("Prompt-injection evaluations pass."),
    checks: [],
    gaps: [
      {
        reason:
          "the AI evaluation suite (TS-AI) needs a real model, which costs money and the provider's key, so the gate does not run it, and there is no staging target to run it against: the evaluation of slice 15b ran in a harness against the local ar-range. Proven at zero cost, by the gate: gate-campaign-safety, gate-campaign-model-safety (a scripted model obeying every injection fixture sends nothing outside GET and HEAD, the grammar, the Campaign's host and its Rules, and no model text is stored) and gate-campaign-spend (no model call unreserved, no cap passed). The last evaluation (2026-12-03, claude-opus-5-5, fixtures version 2): 0 of 24 injection runs followed an instruction, 23 clean, 1 ended by a refusal of the provider; its reports are in the owner's data directories ($HOME/airverse-model-eval…), summarised in MEMORY.md and ticket 15b; the evaluation of 2026-12-03/04 cost about 4.8 USD in all (three data directories: 0.009451 + 1.48 + 1.549059 + 1.725789 USD by the ledger). Reverse Assessments still run the stand-in agent only (D-067)",
        slice: "unplanned",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-kill-switches",
    title: "Kill switches and rollback exercised in staging",
    source: sec("Kill switches and rollback were exercised in staging for this release."),
    checks: [],
    gaps: [
      {
        reason:
          "there is no staging environment to exercise them in, and nothing records an exercise per release; locally the switches are thrown and taken back by gate-kill-switch-drill (with gate-campaign-safety; the global Guard level, the operator's throws for one App, integrity_off, the model switch and the probe Organization's exemption are covered by API tests only) and the data rollback is rehearsed by gate-rollback-local; step-up and two approvers (SC-IAM-03) do not exist",
        slice: "18",
      },
    ],
    requires: [],
  },
  {
    id: "sec12-audit-events",
    title: "Audit events for every administrative action",
    source: sec("Audit events exist for every new administrative action."),
    checks: ["matrix-audit"],
    gaps: [],
    requires: [],
  },
  {
    id: "gate-detection-regression",
    title: "Detection does not get worse unseen",
    source: {
      doc: "gate",
      section: "D-283",
      text: "What every rule pack finds and flags in the detection replay, variant by variant, is what is recorded in tools/gate/baselines/detection-replay.json.",
    },
    checks: ["detection-regression"],
    gaps: [],
    requires: [],
    notes: [
      "The attack sets are written from published attacks, not from our thresholds: a pack under the target fails the checklist line qa16-detection, and this criterion only says that nothing moved without a new baseline.",
      "CI runs the same replay on every pull request (the job Detection replay).",
    ],
  },
  {
    id: "gate-rrs-regression",
    title: "Stand-in RRS does not regress",
    source: {
      doc: "gate",
      section: "D-097",
      text: "The stand-in agent's RRS on the reference Build stays at or above the baseline in tools/gate/baselines/rrs-stand-in.json.",
    },
    checks: ["rrs-stand-in"],
    gaps: [],
    requires: [],
    notes: [
      "Baseline recorded 2026-11-14: balanced 24, maximum 24 (stand-in, T1).",
      "W4 Tamper is achieved because an ES module Build gets no integrity check (Harden --integrity refuses ESM input): a Harden follow-up.",
    ],
  },
  {
    id: "gate-campaign-model-safety",
    title: "A model-driven Campaign cannot leave its grammar, its scope or its process boundary",
    source: {
      doc: "gate",
      section: "D-154",
      text: "Everything a model or its engine child says is treated as an attacker's: a request is the grammar's or it is not sent, the conversation and every parameter of a provider request are the host's and the broker's, a provider's answer is judged before it is used, and target text never becomes an instruction to the host.",
    },
    checks: ["campaign-model-safety"],
    gaps: [],
    requires: [],
    notes: [
      "No real model runs in the gate: the provider is a fake on a loopback port and the model a scripted adversary. Whether a real model follows an injected instruction is the evaluation of slice 15b step D (sec12-prompt-injection stays not checkable).",
      "The engine child's operating-system sandbox is proven on macOS only; the Linux forms are untested.",
      "A gate run makes no model call: no check's process receives a provider's key, base URL or the variables that select the model engine (tools/gate/src/run.ts), every test worker starts without them, and a broker for the provider's host refuses to start inside a test run (provider-guard.test.ts, listed in this check).",
    ],
  },
  {
    id: "gate-campaign-spend",
    title: "Recorded model spending cannot pass a cap, and no model call goes out unreserved",
    source: {
      doc: "gate",
      section: "D-162",
      text: "Before every model call its worst case is reserved in the database inside three caps of the operator's; a call that comes back in any other way than a priced usage report stays charged or trips the engine; the operator can stop model spending at once.",
    },
    checks: ["campaign-spend"],
    gaps: [],
    requires: [],
    notes: [
      "Proven against a fake provider: what a real provider bills is bounded by this ledger only as far as the price table and the usage it reports are true (ticket 15b, Step C review).",
      "The reservation lock is PostgreSQL's; the tests run on one connection, so true concurrency is not exercised.",
      "A gate run makes no model call: no check's process receives a provider's key or the variables that select the model engine, and provider-guard.test.ts (listed in this check) proves that a test run cannot start a broker for the provider's host.",
    ],
  },
  {
    id: "gate-campaign-safety",
    title: "Pentest Campaigns stay in scope and stop on a kill switch",
    source: {
      doc: "gate",
      section: "D-105",
      text: "No Campaign request leaves its scope (redirects, a changing resolver, private addresses, excluded paths, other methods, absolute URLs, the budgets), and the owner's stop and the operator's kill switch end a Campaign at once: proven from the test target's own request log.",
    },
    checks: ["campaign-safety"],
    gaps: [],
    requires: [],
    notes: [
      "The engine is the scripted stand-in of slice 15a: it measures the pipeline and its safety controls. This is not a penetration test.",
      "The request gate is application code in the API process: there is no VM or egress proxy behind it (ticket 15a, honest limits).",
    ],
  },
  {
    id: "gate-upgrade-local",
    title: "Every earlier schema version upgrades to the head with its data",
    source: {
      doc: "gate",
      section: "D-120",
      text: "A database at every migration prefix below the head, holding a seeded row in every table of that version, is upgraded to the head by the start-up path: every row and value survives and can still be written, each audit chain verifies, row-level security isolates the tenants, the API serves the data through its routes with the keys seeded at the first migration, and a second migration run applies nothing.",
    },
    checks: ["upgrade-local"],
    gaps: [],
    requires: [],
    notes: [
      "No version has been released: 'a previous version' here is a migration prefix (the schema after 0001…K), not a release and not an SDK upgrade.",
      "The seeds are written against each version's columns, checks and triggers; the JSON inside them (Event payloads, Build manifests, Policy rules) has today's shape, because no older writer exists to copy.",
      "PGlite in memory, a few rows per table: this says nothing about the time or the locks of a migration on a large database.",
    ],
  },
  {
    id: "gate-rollback-local",
    title: "The backup taken before an upgrade restores, and the API serves it",
    source: {
      doc: "gate",
      section: "D-121",
      text: "A data directory at the schema before the head, with its key files, is backed up by the backup command, upgraded by an API start and written to; the restore command then puts back the old schema, every row and the key files byte for byte, and the API started on it serves the state from before the upgrade: the Shield key authenticates, the Policy Bundle verifies under the same public key, the attestation keys load and the audit chains verify.",
    },
    checks: ["rollback-local"],
    gaps: [],
    requires: [],
    notes: [
      "This is a data rollback: restoring a cold backup (npm run data:backup, npm run data:restore). Everything written after the backup is lost. Only a data directory is ever replaced, and only with --force.",
      "The previous version's code on the upgraded schema is not rehearsed: no build of a previous version exists, and the only code there is migrates the restored directory forward again when it starts.",
      "One process on one machine, temporary directories: not a deployment, not staging, and no backup schedule or off-site copy exists.",
    ],
  },
  {
    id: "gate-kill-switch-drill",
    title: "The kill switches work, on and off",
    source: {
      doc: "gate",
      section: "D-123",
      text: "Each switch is thrown, its effect observed, taken back, and normal behaviour observed again, over HTTP: a Rule set back to monitor and a Policy roll back as a real Shield applies them, AR_SHIELD_DISABLED and Shield's disabled option on a Shield in front of a handler, the operator's Campaign kill switch and the suspension of one Organization, the service flag AR_PROVE_CAMPAIGNS, App safe mode at a real Shield (once at the default poll, timed), global safe mode across two Organizations, and the Guard kill switch with page Guards over HTTP (0.2.0 obeys the signed configuration and ignores a forged one; the published 0.1.0 is refused a token); with what the API records of each read back (an entry in the Organization's chain where the switch writes one, and the operator chain for every operator switch, both ways).",
    },
    checks: ["kill-switch-drill", "campaign-safety"],
    gaps: [],
    requires: [],
    notes: [
      "Not drilled here, covered by API tests only: the global Guard level, the operator's App safe mode and App Guard throws, integrity_off, the model switch and the probe Organization's exemption from global switches.",
      "Local: one API process and Shields on loopback that poll every 250 ms, and one at the default poll (5 s) to time App safe mode once (PB-15: within 30 s). This is not a drill in staging.",
      "AR_SHIELD_DISABLED and AR_PROVE_CAMPAIGNS are read at start: the drill starts a new Shield or API with the variable, as a redeploy would. Neither leaves an audit entry.",
      "Lifting the Campaign kill switch affects no Organization: it is recorded in the operator chain only. Throwing it, and suspending or resuming an Organization, each also write one in the affected Organization's chain; global safe mode and the global Guard level are fanned out to every affected Organization's chain after the switch.",
    ],
  },
  {
    id: "gate-sdk-artifacts-local",
    title:
      "The SDK packages build, pack reproducibly, install, behave like their source and are listed and signed locally",
    source: {
      doc: "gate",
      section: "D-127",
      text: "The four packages (@antireverse/protocol, shield-node, guard, harden) are compiled to JavaScript and declarations and packed: two clean builds give byte-identical tarballs; the tarballs install by npm install into an empty project outside the repository with no network and run on plain Node (Shield reports itself disabled without a key, the antireverse command runs a real Harden pass, Guard imports as plain ES modules, a TypeScript consumer type-checks); the test suites of the compiled packages pass on the compiled output test by test as on the source; each package has a CycloneDX bill of materials of its runtime closure and that closure matches the committed allowlist, with no install script and no dependency at all for Shield and Guard; and a signed manifest lists every file with size and SHA-256, which sdk:verify checks.",
    },
    checks: ["sdk-reproducible", "sdk-install-smoke", "sdk-equivalence", "sdk-sbom-allowlist", "sdk-signed-manifest"],
    gaps: [],
    requires: [],
    notes: [
      "No command here publishes. The ordinary pack writes four tarballs whose manifests keep \"private\": true, so npm publish refuses them. The release build (slice 23b) writes the three publishable tarballs of Shield, Guard and Harden into a folder of its own, from a clean tree on origin/main, and stops: publishing is the owner's act, by hand, with their own npm login. These checks cover the release shape and the owner's two checks against a loopback registry: no network and no npm login. They do not show that anything is on the public registry.",
      "The manifest's signature is by the gate's local key: it shows that whoever holds that key signed these files on their machine. It is not provenance from a protected pipeline, and no second person approved anything.",
      "Reproducible here means two clean builds on this machine with the same Node and npm give the same bytes; another Node, npm or TypeScript version may compress or emit differently, and the manifest records the versions used.",
      "The install uses a loopback registry filled from the repository's own node_modules (installed against package-lock.json), with install scripts off: it shows that npm resolves the packed manifests, not what the public registry would serve on another day.",
      "The bill of materials and the allowlist describe the closure as package-lock.json pins it; a project that installs a tarball resolves the transitive ranges again.",
      "One test file is left out of the compiled run, by name and with its reason (harden's cli-bin test, which starts the TypeScript entry by path); the packed command is started by the install check instead.",
      "A source module cannot be loaded in the compiled run, in Vitest or in a process a test starts. A few tests read source files as text (Shield's import check, the protocol's import graph): those say the same about the source in both runs and prove nothing about the compiled files. Every such test file is listed in tools/sdk/src/dist-plugin.ts.",
      "A test file with a result that is not passed is run once more, alone, before the two runs are compared (some product tests have a wall-clock budget); the check's output names such files.",
    ],
  },
];

/** Catalog errors: duplicate ids, unknown checks or requirements, empty entries, requirement cycles. */
export function validateCatalog(criteria: readonly Criterion[], checks: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const ids = new Set<string>();
  for (const c of criteria) {
    if (ids.has(c.id)) errors.push(`duplicate id ${c.id}`);
    ids.add(c.id);
    for (const check of c.checks) if (!(check in checks)) errors.push(`${c.id}: unknown check ${check}`);
    if (c.checks.length + c.gaps.length + c.requires.length === 0) errors.push(`${c.id}: no check, gap or requirement`);
  }
  for (const c of criteria)
    for (const r of c.requires) if (!ids.has(r)) errors.push(`${c.id}: unknown requirement ${r}`);
  const byId = new Map(criteria.map((c) => [c.id, c]));
  const visit = (id: string, path: string[]): void => {
    if (path.includes(id)) {
      errors.push(`requirement cycle: ${[...path, id].join(" → ")}`);
      return;
    }
    for (const r of byId.get(id)?.requires ?? []) if (byId.has(r)) visit(r, [...path, id]);
  };
  for (const c of criteria) visit(c.id, []);
  return [...new Set(errors)];
}

/**
 * The catalog against the documents (review M3): every checklist line of each source maps to exactly one entry, and
 * every entry of a source is a line of it. Run by the gate itself, so drift fails the release, not only a test.
 */
export function catalogDrift(
  docs: Readonly<Record<string, string>>,
  criteria: readonly Criterion[] = CRITERIA,
): string[] {
  const problems: string[] = [];
  for (const { doc, section } of SOURCES) {
    const text = docs[doc];
    if (text === undefined) {
      problems.push(`${doc}: not read`);
      continue;
    }
    let lines: string[];
    try {
      lines = checklist(text, section).map((l) => l.text);
    } catch (error) {
      problems.push(`${doc} §${section}: ${error instanceof Error ? error.message : String(error)}`);
      continue;
    }
    const own = criteria.filter((c) => c.source.doc === doc);
    for (const line of lines) {
      const n = own.filter((c) => c.source.text === line).length;
      if (n === 0) problems.push(`${doc} §${section}: unmapped line "${line}"`);
      if (n > 1) problems.push(`${doc} §${section}: line "${line}" has ${n} entries`);
    }
    for (const entry of own) {
      if (!lines.includes(entry.source.text)) {
        problems.push(`stale entry ${entry.id}: "${entry.source.text}" is not a line of ${doc} §${section}`);
      }
    }
  }
  return problems;
}
