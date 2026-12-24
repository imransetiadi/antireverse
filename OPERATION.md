---
title: "Airverse — Operation"
aliases: [OPERATION]
project: anti-reverse
doc: OPERATION
version: 0.1.0
status: approved
updated: 2026-11-10
language: en
tags:
  - anti-reverse
  - spec/operation
related:
  - "[[PRD]]"
  - "[[SDD]]"
  - "[[SECURITY]]"
  - "[[PERFORMANCE]]"
  - "[[QASUITE]]"
  - "[[UIUX]]"
  - "[[MEMORY]]"
---

# Airverse — Operation

How Airverse is built, released, run and recovered — by the team operating the cloud, and by customers operating the parts that live in their environment. Targets come from [PERFORMANCE.md](PERFORMANCE.md); controls from [SECURITY.md](SECURITY.md).

---

## 1. Operating model

| Part | Runs in | Operated by | If it fails |
|---|---|---|---|
| Harden CLI and plugins | Customer CI | Customer | Build fails loudly; `--skip` flag ships unprotected with a recorded warning |
| Guard | Customer's shipped client | Customer deploys; Airverse can disable remotely | Application continues without Guard |
| Shield | Customer backend | Customer | Fail-open by default; local environment switch disables it |
| Edge: Attestation, Ingest, Policy CDN | Airverse cloud, multi-region | Airverse | Shield keeps last bundle; attestation grace period |
| Control plane, Radar, Console | Airverse cloud | Airverse | Enforcement continues locally; visibility and updates pause |
| Prove sandboxes | Isolated Airverse account | Airverse | Assessments queue or report `inconclusive` |

**First rule of operation:** the customer's product stays up. Every procedure below prefers a temporary loss of protection to a loss of availability, unless the customer marked a route fail-closed.

## 2. Environments

| Environment | Purpose | Data | Change path |
|---|---|---|---|
| Local | Development with all services in containers and the reference target `ar-range` | Synthetic | — |
| Preview | Per-pull-request deployment of Console and API | Synthetic | Automatic, destroyed on merge |
| Staging | Production-shaped; continuous Pentest Campaigns and nightly suites run here | Synthetic | Automatic from main |
| Production | Customers | Real | Progressive delivery (§5) |
| Prove (isolated) | Sandboxes only; no route to core | Tenant artifacts in transit | Automated image pipeline |

Production data never leaves production. Tests use synthetic data only.

## 3. Infrastructure

- Topology, accounts and regions: SDD §17.
- Everything is defined as code and changed only through reviewed pull requests; console changes in the cloud provider are alarmed.
- Images are minimal and immutable; a rebuild, not a patch-in-place, delivers every fix.
- Secrets come from the secret manager at start; none in images, repositories or CI variables beyond federated identity.

### 3.1 The packaged deployment (slice 30c)

`deploy/Dockerfile` builds three images from the repository root, `--target api`, `--target console` and `--target backup`; `deploy/compose.yml` runs them with PostgreSQL 16 on one host, and `deploy/env.example` lists every setting. CI builds and starts exactly that (check "Deployment images"): the API must answer `/healthz` on a database it migrated, the Console must answer, and the Campaign engine must run in the API container, in a network and process namespace of its own.

- **Provider-neutral.** Nothing in the package names a cloud. Any host that runs containers (or a Kubernetes cluster, with the same two images and the same variables) can run it. TLS, the domain and the reverse proxy are the operator's; the compose file publishes both services on 127.0.0.1 only.
- **Addresses** (slice 61). `AR_PUBLIC_API_URL` is required: the API's public address, which the Console writes into the set-up code that customers copy. The compose file sets `AR_TRUSTED_PROXIES` to `attached`, the package's own network, so that visitors behind one reverse proxy, on the host or in a container beside the package, count by their own networks. The proxy has to write `X-Forwarded-For` (nginx has to be told), and what stands before it, such as a CDN, has to be named: §12. Set `none` if you publish the ports yourself without a proxy. CI proves both on the running package (`.github/scripts/package-addresses.sh`).
- **Secrets** reach the containers as environment variables at start (the compose file reads them from `deploy/.env`, which git ignores). None is built into an image.
- **The API's volume `/data` holds the key files** (the API writes them beside its data directory, `/data/pg`, which stays empty on a server): the Policy Bundle signing key, the attestation keys, the audit key, the Guard configuration key, the mail hash key and the usage salts. The database is on PostgreSQL, but a new `/data` is a new identity: Shields stop trusting new bundles. Back it up with the database (next point) and never share one volume between two API processes.
- **Backup and restore** (slice 30d). Two services that `up` never starts. Below, `dc` stands for `docker compose -f deploy/compose.yml --env-file deploy/.env`.
  - Set `AR_BACKUP_DIR` in `deploy/.env` to a folder on the host that user 1000 owns (`install -d -o 1000 -g 1000 -m 700 /srv/airverse-backups`), best on another disk. Without it, backups go to a Docker volume beside the database and are lost with the host.
  - Once, and after every upgrade: `dc --profile backup build`.
  - `dc run --rm backup --keep 35` writes `airverse-<UTC time>/` with the dump, the key files and a manifest. Then it removes complete backups of the same installation that are older than 35 days, never the newest three. Without `--keep` it removes nothing. For every night, call it from cron on the host with the full path of the checkout, and look at the exit code: 0 is a complete backup. It names folders (`….partial-…`) that an interrupted backup left: look at them and remove them, they may hold keys.
  - To restore: `dc stop api console advisories`, `dc run --rm restore --from /backups/<name> --force`, `dc up -d`. After the loss of both volumes, run the restore before the first `up` and leave out `--force`; if the API was started first, it has made new keys and tables, and `--force` replaces them.
  - A restore is one transaction: one that fails or is killed leaves data and keys as they were. The key files follow the database within an instant; if the command ends exactly there, it says so (or, killed, says nothing) and the same restore once more settles it. Its exit code 0 means that both are in place.
  - A backup holds private keys and customer data in clear. Copy it to another machine, encrypted, with a tool of your own.
- **Pentest Campaigns** (slice 51). Off until `AR_PROVE_CAMPAIGNS=1` is set in `deploy/.env`. The engine's child runs without network in a namespace of its own (`unshare`), which Docker's default filter of system calls refuses: `deploy/seccomp-api.json` is that default (of Docker 29.1.3) with the one call added, and the compose file gives it to the API container alone. AppArmor and the capabilities stay Docker's own. On another container host, give the API the same profile, or every Campaign ends in `engine_error`; `GET /v1/ops/prove` then says `no_answer`. It says the same where the host's kernel or AppArmor refuses user namespaces to unprivileged processes. The API's memory limit for an engine child (384 MB) does not hold inside `unshare`, because it watches the wrapper; the engine's heap limit (128 MB) does. If you do not use Campaigns, you can take `security_opt` out of the compose file: it opens kernel code that the default keeps shut. When you renew the profile from a newer Docker, add the entry for `unshare` again.
- **Start-up** is the same path as everywhere: the API migrates the database under an advisory lock, so a rolling start of several API containers is safe; one container per `/data` volume.
- **Upgrade**: a backup (`dc run --rm backup`), the new version of the checkout, `dc --profile backup build`, `dc up -d`. An installation from before slice 61 needs a line `AR_PUBLIC_API_URL=` with its address in `deploy/.env` first: without it every `dc` command stops and names it. The images are never patched in place. The API migrates the database at its start, and a migration is not undone. Migration 0072 (slice 38) rewrites the table of the Events: about 25 seconds for a million of them, in which the API does not answer, and free disk space of about what the database holds. The way back, in this order: `dc stop api console advisories`; the restore of that backup with `--force`, still with the newer checkout; the earlier version of the checkout; `dc build`; `dc up -d`. (Started before the rebuild, the newer API would migrate the restored database again.)
- **Going back without a restore** (slice 64). An earlier version, from slice 64 on, refuses to start on a database that a newer one has migrated, because that is what a forgotten restore looks like. Its line in the log (`dc logs api`) names the newest migration of the database. If you must go back and cannot lose what was written since the upgrade, write that name into `AR_ACCEPT_NEWER_DATABASE=` in `deploy/.env` and run `dc up -d`. The earlier version then serves on the newer schema, with these losses until you go forward again:
  - An export of an Organization leaves out the tables that the earlier version does not know, and its retention does not trim them. A new column of a table that it knows is exported as it is, and a secret in it would not be hashed: do not hand out exports made in that time.
  - What the newer version wrote stays, but a page of the Console that would list something of a new kind (an Incident of a new Rule, a Finding of a new class) can fail to open.
  - Nothing else of the API failed when the tests of releases 0.3.0 and 0.2.0 ran once on the schema of 2026-12-24. No test promises it for a later migration.

  Start the newer version again when you can, and empty the line: it holds for that one migration only. CI rehearses both ways back on the running package (`.github/scripts/package-going-back.sh`).
- **What the images hold** (slice 31a): Node, the source and the runtime dependencies. No npm, npx or yarn, no compiler and no test tool: start a command inside a container with `node` (the API's own commands with `node --import tsx <file>`). The database client (`pg_dump`, `pg_restore`, `psql`) is only in the backup image.
- Still to decide with the owner (not in the package): where it runs, the domain, mail sending, and the managed PostgreSQL service if not the container.

### 3.2 Advisories (slice 65)

Exposure compares the packages of every App with a local copy of the npm records of [OSV](https://osv.dev): GitHub's advisories and the reports of malicious packages. Without that copy no Finding is ever made. The Console says on every Findings page when the copy was loaded, and warns when it never was or when it is three days old; the API says the same once a day in its log.

- **In the package** the service `advisories` does it: it loads the list at once when there is none or when it is a day old, and then once a day. It fetches `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip` and sends nothing. `dc logs advisories` shows each import with its counts, or why it failed and when it tries again (after 1, 5 and 15 minutes, then every hour).
- **Elsewhere**, the same command from cron or a Kubernetes CronJob, in the API's image with the API's `AR_DATABASE_URL`: `node --import tsx apps/api/src/vulns/cli.ts`. Its exit code is 0 when the list was imported. It may run beside the API. One import runs at a time; a second one ends with an error.
- **Without a way to the internet**, set `AR_ADVISORIES=0`, bring the file by hand and run `dc run --rm -v /path/all.zip:/all.zip:ro advisories node --import tsx apps/api/src/vulns/cli.ts --file /all.zip`. Behind a proxy, give the service `HTTPS_PROXY` and `NODE_USE_ENV_PROXY=1`.
- **On a development machine** (no `AR_DATABASE_URL`) the data directory has one owner: stop the API, run `npm run vulns:sync -w @antireverse/api`, start the API again.
- **The import only stores.** The API looks once a minute for an import that finished, compares every Organization's packages, opens the Incidents and sends the alerts. It works in short transactions, so requests go on meanwhile. If it is stopped in the middle, the next start goes on; if it is killed, the next start or another API does so after ten minutes at most. If an Organization fails, the log says `failed=1`, the others are done, and that one is tried again every hour; its own pages keep the date of the last list that it was compared with.
- **What it takes** (measured with the archive of 2026-12-24, 234,846 records): 226 MB of traffic a day and as much free space in the container's `/tmp` while it runs, about 420 MB of memory, 20 seconds after the download (11 when nothing changed) and 128 MB in the database. A record that this version cannot read is left out and counted (`invalid`, `too_large`): 2 of 234,846.
- **When the archive changes its shape**, the workflow "Advisories" is red the next morning: it imports the real archive into an empty database every night. An import in which more than one record in twenty is unreadable (and more than 20 are) stores nothing and fails, so the list of every installation stays as it is and their Consoles start to warn after three days.

## 4. Development workflow

Applies to humans and coding agents alike. It is the methodology of the references in PRD §19, written as our own rules.

| Step | Rule | Evidence required |
|---|---|---|
| 1 Design | No code before an approved design: intent, goals, non-goals, anti-goals, approaches, threat-model delta | Design document approved by a human |
| 2 Slice | Work is cut into tracer-bullet tickets — thin, end-to-end, demoable — each declaring what blocks it | Ticket list with blocking edges |
| 3 Plan | Each ticket gets a plan of small tasks, every task with its own test cycle and exact interfaces | Plan linked to the spec |
| 4 Build | Red, green, refactor. Start in an isolated branch or worktree | A test seen failing, then passing |
| 5 Review | Two independent passes: standards, and conformance to the specification | Review record; critical issues block |
| 6 Verify | Run the proving command and read its output before saying "done" | Fresh command output |
| 7 Merge | Pull request states the change, before/after evidence, and a merge-danger call: one-way or two-way door, and blast radius | Completed template |
| 8 Remember | Decisions with reasons and lessons from corrections are saved when they happen (MEMORY.md §6) | Decision or lesson entry |

Branching is trunk-based with short-lived branches. Wide mechanical refactors use expand → migrate in batches → contract so main stays green.

## 5. Continuous integration and delivery

| Stage | Runs | Blocks on |
|---|---|---|
| Pull request | Formatting, types, unit, contract, integration for touched modules, security scans, hot-path benchmarks, tenant and authorization matrices | Any failure |
| Main | Build once, sign, produce bill of materials, deploy to staging | Build or signing failure |
| Staging | End-to-end, detection replay, equivalence corpus, resistance smoke test, accessibility checks | Any failure |
| Production canary | 1 % → 10 % → 50 % → 100 % with automated analysis at each step | SLO burn, error rate, **block-rate anomaly**, latency regression |
| Post-deploy | Synthetic probes for PB-13 and PB-15, SLO dashboards | Automatic rollback when probes fail |

Rules:

- **One artifact** moves through all environments; nothing is rebuilt for production.
- **Database changes** are backward-compatible with the previous release: expand, migrate, then contract in a later release.
- **Behaviour changes** ship behind flags; flags have owners and expiry dates.
- **Policy-affecting changes** (rule engine, bundle format, managed rule packs) additionally replay 24 hours of staging traffic and compare decisions before and after; any unexplained difference blocks the release.
- **Rollback** is one command and is rehearsed for every release (SECURITY.md §12). As built (slice 64): after a release with a migration, the API of the earlier one refuses to start until the backup is restored or the operator accepts the newer schema (§3.1), so an automatic rollback has to set `AR_ACCEPT_NEWER_DATABASE`.
- Services deploy on demand, typically daily. Freeze windows apply when a service has exhausted its error budget.

### 5.1 Security scans (slice 31a)

`.github/workflows/scans.yml` runs on every pull request, on every push to main and every Monday, because the vulnerability data changes without a commit. It can also be started by hand (Actions → Security scans → Run workflow).

| Check | Scanner | Fails on |
|---|---|---|
| Secret scan | gitleaks, over every file version in the git history of what is checked out: also in merge commits, in files marked as binary and in lines or files the repository asks scanners to skip. Before each scan a self-test plants keys in those places | Any key, token or password that is not in the accepted list; a history that is not whole |
| Static analysis | CodeQL, over our TypeScript and JavaScript and the workflow files: all of them on a pull request too, not only the changed lines | A finding of severity 7.0 (High) or more that is not in the list; an entry of the list that matches nothing |
| Image scan | Grype, over the API and the Console image | A High or Critical vulnerability with a published fix that is not in the list |

`tools/gate/src/scan-cli.ts` judges the three reports against one list, `tools/gate/baselines/scan-accepted.json`. The log and the run's summary show what is new, what is below the bar and which entries can go. Pull requests also run `npm audit` ("Lint and type-check").

When a check fails:

1. **A real key:** revoke it where it was issued, at once. The repository is public, and deleting the line does not take the key out of the history or out of a copy. Then remove it from the code, and accept the dead value in the list with a reason that says when it was revoked.
2. **A weakness in our code:** fix it test-first (SC-SDL-05). If it is not one, accept it: the log prints the entry to add, and the reason says why the code is safe.
3. **A vulnerable package in an image:** rebuild on the current base image, or update the package. Accept it only when it cannot be reached here, and say why.

If "Static analysis" of a pull request says that the entries of `apps/range` and the stub API match nothing although nobody touched those files, the scan read the changed lines only: a new version of the CodeQL action no longer obeys `CODEQL_ACTION_DIFF_INFORMED_QUERIES`. Correct the workflow and keep the entries.

An accepted secret is one exact value in one file; an accepted code finding is one exact line in one file, as many times as `count` says. Moving the line keeps it accepted, changing it does not.

A High or Critical vulnerability without a published fix does not fail the check, since no rebuild removes it. The image scan lists them, together with those nobody has rated yet, and the release gate asks a person to read the list before a release.

The scanners are pinned: the two that are not GitHub's own run as container images named by digest. To update one, take the new version's digest from its publisher's registry, change it in the workflow together with the version in the comment, and read the findings of the pull request as new ones. No scan job has a secret or a token that can write.

### 5.2 Fuzzing (slice 43)

`.github/workflows/fuzz.yml` tries new hostile input against Shield and the API every night at 18:41 UTC, three minutes for each property. It can also be started by hand (Actions → Fuzzing → Run workflow), with a seed and a time. GitHub mails whoever last changed the schedule when a night fails.

A red night is a finding, not a flaky test. The log says which property failed, with the seed, the path and the smallest input:

1. Try it again: `FUZZ_SEED=<seed> FUZZ_PATH=<path> npx vitest run --project fuzz -t "<name>"`. For the property about the API give `FUZZ_SECONDS=180` in place of the path.
2. Decide what is wrong: the product, or what the property expects. A way past Shield is reported as a vulnerability (.github/SECURITY.md), not in a public issue.
3. Write a test with that input in the package at fault, see it fail, and correct the code. Then run the property again with the same seed.

### 5.3 Compatibility (slices 44 and 47)

`.github/workflows/compatibility.yml` uses the SDK packages where customers run them: every night at 19:23 UTC, by hand, and on a pull request that touches the packages or what they are built from.

- **"Installed" is red:** a customer on that system and Node meets the same. Run the step there: `npm run sdk:pack`, then `node tools/sdk/compat/installed.mjs dist/sdk` (with `--express 4` where the job says so). When it became red without a change of ours, look at what npm installed: the script asks the registry for the newest Express of that major version.
- **"Bundled" is red:** a page that a bundler made says something else, or reports an error, after Harden; or Harden did not write a script, or wrote it as it was, or refused a minified one for its size, or encrypted no string of a build. Run it here: `npm run sdk:pack`, then `node tools/sdk/compat/bundled.mjs dist/sdk webpack "webpack minified"` (builds by their names, all without one; each bundler has a build of its name and one with ` minified` after it). The project with both pages stays in the temporary folder that it names. The versions of the bundlers are in `tools/sdk/compat/bundlers.json` and change only by hand: raise them there when a bundler has a new major version. What they depend on is the newest that npm finds: when the job became red without a change of ours and already the page *as it was built* fails, a bundler broke with one of its own dependencies; pin that one under `overrides` in the script, as for Parcel.
- **"Tests" is red:** the test names the difference. It is a defect of the package, or a test that expects what only one system does. Such a test says what it expects on each system; it is not skipped, because the comparison with the compiled packages refuses skipped tests.
- **"The list of Node lines" is red:** Node began or ended an LTS line. Change `tools/sdk/compat/node-lines.json` as the log says. When a line ends that holds the oldest version we accept, raising that version is a decision of the owner and part of a release (§6).

## 6. SDK release management

| Topic | Rule |
|---|---|
| Channels | `canary` (every merge), `beta` (weekly), `stable` (every two weeks) |
| Versioning | Semantic versioning; breaking changes only in a major, with a migration guide |
| Rollout rings | Internal dogfood → design partners → all customers |
| Support window | Each stable minor is supported for 12 months |
| Protocol compatibility | The cloud accepts the current and previous protocol major for at least 18 months after a new major |
| Deprecation | Notice in the Console and by email at least 90 days ahead; the Console flags Apps on outdated SDKs |
| Integrity | Signed, reproducible, provenance-attested releases with a bill of materials (SC-SUP-01, SC-SUP-02) |
| Emergency | Kill switch, yank, advisory — runbook RB-05 |
| Managed rule packs | Versioned like code; new rules always arrive in monitor mode |

> **As built (slices 27 and 45, 2026-12-23).** One channel: a release is a run of the workflow *Release SDK* that the owner starts and approves; the steps are in the README, "Publishing (owner only)". There are no canary or beta channels and no rings, and the Console does not flag an App on an outdated SDK. `CHANGELOG.md` says what changed, and each package carries its part. Integrity: reproducible tarballs, npm provenance, a bill of materials, and a record in `releases/`. The packages and the API may be upgraded in either order: the gate's check `sdk-upgrade` runs every released Shield and Guard against today's API, and today's packages against the API of the newest release. Yanking a version is `npm deprecate`, by hand, by the owner.

## 7. Observability

- **Signals:** traces, metrics and structured logs through one open standard. Logs carry tenant and request identifiers and no personal data.
- **Dashboards:** one per SLO (PERFORMANCE.md §3), one per service (rate, errors, duration, saturation), one for the pipeline (lag at every stage), one for Prove (queue, sandbox count, spend), one for SDK adoption by version.
- **Product-safety metrics**, watched as closely as uptime: global and per-tenant block rate, challenge rate, rule rollback count, Guard verdict mix, Shield fail-open count, event-drop count.
- **Synthetic probes** every minute per region: emit a marked event and time its appearance; publish a marked block and time its enforcement.
- **Alerting on error-budget burn:** page at 14.4× burn over 1 hour (confirmed over 5 minutes) and at 6× over 6 hours (confirmed over 30 minutes); open a ticket at 1× over 3 days.
- Every alert links to a runbook. An alert without a runbook is a defect.

## 8. Incident management

| Severity | Definition | Response |
|---|---|---|
| SEV1 | Customer traffic wrongly blocked at scale; SDK integrity problem; cross-tenant exposure; signing-key compromise; Attestation or policy distribution down beyond the grace period | Page immediately; incident commander within 10 min; updates every 30 min; status page |
| SEV2 | A major function degraded: event lag over 5 min, Console unavailable, detections delayed, one tenant's enforcement affected | Page; updates hourly |
| SEV3 | Minor degradation with a workaround | Next business day |
| SEV4 | Cosmetic, no customer impact | Backlog |

- **Roles:** incident commander, operations lead, communications lead. One person does not hold two roles in a SEV1.
- **First move in any enforcement-related incident:** stop the harm with the smallest switch that works — rule to monitor → App to safe mode → global safe mode. Diagnose afterwards.
- **Communication:** status page for platform incidents; direct notice to affected tenants; security incidents follow SECURITY.md §11.
- **Afterwards:** a blameless review within 5 working days. Each action item becomes a regression test, a runbook change, or a lesson in MEMORY.md — otherwise it is not done.

> **As built (slice 18i, 2026-12-17).** Rule to monitor, App safe mode and global safe mode all exist. App safe mode: the App Environment's Policy page (type the Environment and give a reason), or `PUT /v1/apps/:appId/environments/:environment/safe-mode` with `X-Airverse-Reason`, or the operator's `POST /v1/ops/safe-mode/apps/:appId/environments/:environment/{enable,disable}`. Global safe mode: `/ops` (type `all Apps`), or `POST /v1/ops/safe-mode/{enable,disable}`. The synthetic probe's Organization is exempt. Every Rule and virtual patch is served as Monitor at Shield's next poll; the drill measured 5.9 s at the default 5 s poll. Containment blocks keep blocking, and the stored Policy does not change. A reason is required both ways, and there is no step-up and no second approver (SC-IAM-03, §12).

## 9. Runbooks

| ID | Trigger | Immediate action | Resolution | Verify |
|---|---|---|---|---|
| RB-01 | Block or challenge rate anomaly; customer reports legitimate users blocked | Set the suspected rule to monitor; if unclear, App safe mode; halt rollouts | Identify the rule or signal, fix or roll back, replay traffic against the fix | Block rate back to baseline; affected tenant confirms |
| RB-02 | Ingest lag or backlog alarm | Scale consumers; confirm degradation order engaged | Remove the slow stage's bottleneck; replay from the log | Lag under threshold; freshness probe green |
| RB-03 | Attestation errors or latency over SLO | Shift traffic to the healthy region | Fix or roll back the faulty deployment | Probe green in all regions; verdict mix normal |
| RB-04 | Platform published a faulty Policy Bundle | Re-publish the previous bundle version; pin it | Fix compiler or data; add a replay test for the case | Shields report the pinned version |
| RB-05 | Faulty or malicious SDK release | Kill switch for Guard collectors; mark the version yanked; pin CDN assets to the previous version | Root cause, clean release, advisory with affected versions | Adoption dashboard shows the bad version draining |
| RB-06 | Signing-key compromise suspected | Disable the key; activate the standby key; publish a new signed key set | Re-sign bundles and remote configuration, force refresh, investigate access | All Shields accept the new key set; old key rejected |
| RB-07 | Analytics store pressure: disk, merges, slow queries | Shed per degradation order; pause heavy queries | Add capacity or adjust retention; move large tenants | Query budgets met |
| RB-08 | Volumetric or application-layer attack on edge services | Engage CDN protections and per-tenant throttles | Tune limits; block sources | SLOs recover; other tenants unaffected |
| RB-09 | Suspected sandbox escape or unexpected egress | Terminate all sandboxes; freeze the Prove account | Snapshot for forensics, rotate anything reachable, rebuild images | Clean-room test run passes; egress logs clean |
| RB-10 | Suspected cross-tenant exposure | Disable the affected feature path by flag | Scope the exposure, preserve evidence, fix, add a matrix test | Matrix suite passes; affected tenants notified |
| RB-11 | Model provider outage, rate limiting or refusal surge | Pause non-urgent AI jobs; mark Assessments `inconclusive` rather than scoring | Fail over per gateway configuration; resume queue | Queue drains; no score published without full coverage |
| RB-12 | Campaign emergency stop, or a target-impact complaint | Kill switch; destroy the Campaign machine | Review Rules of Engagement and engine behaviour; contact the tenant | No further traffic at the target |
| RB-13 | Tenant offboarding or deletion request | Confirm identity and authority | Run export, then deletion across all stores; revoke keys | Deletion report; spot check finds no records |
| RB-14 | Regional failure | Invoke failover for edge; assess the core | Restore core in the secondary region from replicas and backups | Recovery objectives in §10 met |
| RB-15 | Abuse report or Acceptable Use Policy suspicion | Suspend Prove for the Organization | Investigate with audit log and evidence; decide reinstatement or termination | Decision recorded |
| RB-16 | Customer reports Guard breaking their application | Per-App Guard kill switch | Reproduce on the compatibility matrix, fix, add the case to the false-positive corpus | Customer confirms; corpus test passes |

> **As built (slice 18i, 2026-12-17).** RB-01: rule to monitor, App safe mode and global safe mode as §8 says. Percentage rollout does not exist, so re-enabling is the lift. RB-05: the Guard kill switch exists, global on `/ops` or `POST /v1/ops/guard` `{ level, reason }`, per App as RB-16. Marking a version yanked and pinning CDN assets do not exist. RB-12: lifting the Campaign kill switch is now recorded in the operator chain (`GET /v1/ops/audit`, `GET /v1/ops/audit/verify`, shown on `/ops`), as every operator switch is, both ways. RB-16: the App's Set-up page, *Guard kill switch* (`off` or `integrity_off`, with a reason), or `PUT /v1/apps/:appId/guard-switch`. Guard 0.2.0 with `configKey` obeys at its next handshake (within 5 min). Guard 0.1.0 pages are refused a token (403 `guard-disabled`) and hold none once theirs expires (within 5 min). While Guard is off, the App's signature Rules are served as Monitor. Under `integrity_off`, a Guard 0.1.0 page believes its integrity report was delivered and does not report again for 24 hours, so lifting it does not bring reports back from those pages at once. Guard and Shield 0.2.0 are built, not published.

**RB-01 in detail (the one that matters most).**

1. Acknowledge. Open the *Enforcement health* dashboard: which App, which rule, since when.
2. Stop the harm: rule → monitor. If more than one rule or the cause is unknown: App safe mode (all rules observe). If several tenants are affected by a platform change: global safe mode and halt the rollout.
3. Confirm with the synthetic block probe and the tenant that legitimate traffic flows.
4. Diagnose using the decision evidence stored with each event: rule, signals, policy version, SDK version.
5. Fix forward or roll back. Replay the incident window against the fix before re-enabling.
6. Re-enable through a percentage rollout.
7. Review: add the traffic pattern to the benign replay set so it cannot regress.

**RB-06 in detail.**

1. Disable the suspected key in the key service; this stops new signatures immediately.
2. Promote the standby key (pre-provisioned, already trusted through the signed key set chain).
3. Publish the updated key set, signed by the root verification key embedded in the SDKs.
4. Re-sign and re-publish every active Policy Bundle and remote configuration; trigger a forced refresh over the push channel.
5. Review key-service audit logs for every use of the old key; identify any artifact it signed after the suspected compromise time.
6. Notify tenants per SECURITY.md §11. Rotate anything else the same access path could reach.

**RB-12 for a model-driven Campaign (as built, slice 15b; no Campaign machine exists — the engine is a child process of the API).** The operator routes take `Authorization: Bearer $AR_OPS_TOKEN` and a JSON body `{ "reason": "…" }`; `/ops` in the Console does the same.

1. Stop the traffic: `POST /v1/ops/prove/kill` ends every running Campaign, whatever its engine, and refuses new ones. To stop only model spending, `POST /v1/ops/prove/model/disable`: no model call starts, running model Campaigns end as `operator_kill`, stand-in Campaigns go on. One tenant: `POST /v1/ops/prove/organizations/<id>/suspend`.
2. Confirm: `GET /v1/ops/prove` shows no active Campaign; the engine child of each ended Campaign is killed within 2 s, the open model call is aborted, and the target's own log shows no request after the stop.
3. Read what happened, never the model's words (none are stored): the Campaign's request log (each sent request with its source — `link`, `seed`, `literal`, `ownership`, `repeat`, `control` — and each refused call as a reason and a size bucket), its Findings, its end reason, and on `/ops` the month's spend, the reservations in flight and the history of the model switch in `prove_model_events`.
4. If the stop came from a spending anomaly (end reason `spend_anomaly`; the engine is tripped, and the trip is kept in the owner-only `prove_switch` row): compare the ledger with the provider's console before anything else. Clear it only when the cause is understood: `POST /v1/ops/prove/model/clear-anomaly`, then restart the API — the engine starts again only with the trip clear. After `broker_ceiling` (the broker's own count since start reached the month's cap): check the ledger, then restart the API.
5. Review the Rules of Engagement with the tenant (exclusions, `queries`, intensity) and contact them, as for any Campaign.
6. Allow again deliberately: `POST /v1/ops/prove/enable` (kill switch) or `POST /v1/ops/prove/model/enable` (model switch). The model switch's changes are kept, with when and why, in `prove_model_events`. Since slice 18i every operator switch, lifting the kill switch included, is also recorded in the operator chain (`GET /v1/ops/audit`).

Verify: no further traffic at the target, the model switch's state and history on `/ops`, and month-to-date spend unchanged since the stop.

## 10. Backup, restore and disaster recovery

| Component | Recovery point | Recovery time | Method |
|---|---|---|---|
| Edge services | 0 (stateless) | ≤ 15 min, automatic | Multi-region active-active |
| PostgreSQL | ≤ 5 min | ≤ 60 min | Multi-zone, continuous archiving, cross-region replica |
| Event log | 0 for acknowledged events in-region; ≤ 15 min cross-region | ≤ 60 min | Replication factor three; cross-region archive |
| Analytics store | ≤ 15 min | ≤ 2 h | Replicated shards; rebuild from the archive when needed |
| Object store | 0 | ≤ 60 min | Versioning and cross-region replication |
| Signing keys | 0 | ≤ 15 min | Multi-region keys; standby keys pre-provisioned |
| Console | — | ≤ 60 min | Redeploy from the artifact |

- Backups are encrypted and retained 35 days.
- A restore of one store is tested every month; a full regional failover drill runs every quarter.
- A recovery that has not been rehearsed is treated as non-existent.

> **As built (slice 18h, 2026-11-24).** None of the above exists yet. What exists is a cold copy for the local embedded database: with the API stopped, `npm run data:backup -- --to <directory>` copies the data directory and the key files beside it, and `npm run data:restore -- --from <directory> --data-dir <directory> [--force]` verifies the copy and puts it back (README, "Backup and restore"). It has no schedule, no encryption, no second location and no point-in-time recovery. The release gate rehearses it locally (`gate-rollback-local`); that is not the rollback of a deployment that §5 asks for.

> **On a PostgreSQL server (slice 28, 2026-12-20).** Set `AR_DATABASE_URL` (`postgres://user:password@host:5432/database`, add `?sslmode=require` for a managed server) and the API keeps its data on that server instead of the embedded database; `AR_DATA_DIR` then only locates the secret key files (the parent of that folder holds `signing-key.json` and its siblings), which must be kept as safely as the database and backed up with it.
>
> - **First start.** The API migrates under an advisory lock, so several instances may start together. The database is Airverse's own, and the user in the URL owns it. That may be an ordinary user: it needs neither superuser nor BYPASSRLS. Use the same user at every start; a version started once as another user leaves tables that belong to that one. Every request runs as another role, `ar_app` (NOLOGIN, no superuser, no bypass of row-level security), and the tenant is set per transaction, never per connection. A user with CREATEROLE makes `ar_app` itself; for any other an administrator of the server runs `CREATE ROLE ar_app NOLOGIN; GRANT ar_app TO "<user>";` once. Where the server has the role already (a second database with another user), only the `GRANT` is needed. The API refuses to start, and names the statement to run, if the user may not create or take on the role, if `ar_app` is a superuser, has BYPASSRLS, owns a table or is a member of a table's owner, or if a table does not belong to the user (a superuser is let in). The server should be PostgreSQL 16 or newer; the connection URL is never logged. `AR_DATABASE_POOL_SIZE` (1 to 100, default 10) sets the connections of one API process. Transactions of one Organization run one at a time (an advisory lock per Organization, as the embedded database ran everything), those of different Organizations in parallel.
> - **Backup.** `npm run data:backup-server -- --to <directory> --key-dir <directory>` (the URL is read from `AR_DATABASE_URL`) writes a `pg_dump` in custom format with the key files and a SHA-256 manifest. `--into <directory>` makes a folder named by the time in it instead, and `--keep <days>` then removes older ones (§3.1). It refuses a key directory without `signing-key.json`. The packaged deployment has the same commands as services (§3.1).
> - **Restore.** Stop the API, then `npm run data:restore-server -- --from <directory> --key-dir <directory> [--force]`. It verifies the manifest and restores into an empty database. With `--force` it replaces everything in the schema `public` of Airverse's database, whatever version wrote it, and the key files. What an administrator has beside that (another schema, an extension, default rights) is neither in the backup nor touched. It is one transaction: a restore that fails or is killed before the COMMIT leaves everything as it was, and the key files follow the COMMIT at once (slice 30d; before, a failed one could leave the database half dropped). It refuses a database that is not Airverse's, and one where the same user is still connected, as a running API is; an API that has been idle may not be seen, so stop it.
> - **Tools.** `pg_dump`, `pg_restore` and `psql` must be of the same major version as the server: a dump of a newer `pg_dump` may not restore on an older server. A managed provider's snapshots and point-in-time recovery are the better backup of the database itself; keep this command for the portable copy and for the key files.
> - **Upgrade.** A new API version applies its migrations at start. CI walks a database through earlier versions on a PostgreSQL 16 server and starts it at the head with every row kept (`upgrade-server.test.ts`, the server twin of the embedded check). Take a backup before an upgrade; a migration is not undone, a restore is.
> - **Checks in CI.** The job "Tests (PostgreSQL server)" runs the server backend, backup and upgrade tests against a `postgres:16` service container. The API's route and database tests run there as well, on databases owned by an ordinary user; on the embedded database they run as a superuser.

## 11. Capacity and cost

- Weekly review of the capacity model (PERFORMANCE.md §10) against measured growth; scale-ahead threshold at 60 % of the design point.
- Per-tenant quotas enforced at the edge; a tenant at 80 % of a quota sees it in the Console before it bites.
- Monthly cost review by unit metric (PERFORMANCE.md §11); anomalies above 20 % month-over-month get an owner.
- Model and sandbox spend have hard ceilings per tenant and globally, with alerts at 50 %, 80 % and 100 %.

> **As built (slice 15b, 2026-12-04).** Model spend has hard ceilings globally, not per tenant: three caps of the operator's in US dollars — `AR_PROVE_SPEND_CAMPAIGN_USD_MAX` (one Campaign), `AR_PROVE_SPEND_MONTH_USD_MAX` (one calendar month, UTC) and `AR_PROVE_SPEND_LIFETIME_USD_MAX` (the life of the database, never reset) — each 0 until set (the model engine is then off) and required in the order Campaign ≤ month ≤ lifetime (recommended 3 / 45 / 50 for a limit of 50 USD). The worst case of every model call is reserved in the database against all three before the call; a Campaign that cannot cover its next call ends as `spend_cap_campaign`, `spend_cap_month` or `spend_cap_lifetime`. The caps live in the owner-only `prove_switch` row, written at the API's start. Alerts at 50 %, 80 % and 100 % of the month go to the log and to the operator webhook (`AR_OPS_WEBHOOK_URL`). The model engine also needs `AR_PROVE_CAMPAIGNS=1`, `AR_PROVE_ENGINE=model`, `AR_PROVE_MODEL` with a price entry at most 90 days old (`apps/api/config/model-prices.json`), the key (`AR_PROVE_MODEL_KEY`, read once at start and handed to the broker) and a proven sandbox — and in this version no setting turns it on in the API (`evaluation_only`): a real model runs only in the evaluation command (`tests/e2e/eval/cli.ts`, stages `smoke`, `fixtures`, `campaigns`, each with `--max-usd` and `--confirm-spend`; never export the key for it, it asks for the key itself and refuses to run while `AR_PROVE_MODEL_KEY` is set). `--report campaigns --data-dir <dir>` rebuilds stage 3's report without a key or a call, and refuses while any provider key variable is set: run it under `env -u AR_PROVE_MODEL_KEY -u AR_PROVE_ENGINE -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_BASE_URL`. The model switch, the anomaly trip and how each is cleared are in RB-12 (§9).

## 12. Access and change management

- Production access is just-in-time, time-boxed, approved and recorded (SC-IAM-06). Access rights are reviewed monthly.
- Break-glass accounts are sealed, alarmed and tested quarterly.
- Changes outside the pipeline are prohibited; emergencies use the same pipeline with an expedited review and a retrospective.
- Customer-visible switches — safe mode, kill switches — require step-up authentication and can require two approvers (SC-IAM-03).
- Sign-in codes are capped per address (5 an hour, `AR_AUTH_CODES_PER_ADDRESS_PER_DAY` a day), per client network (`AR_AUTH_CODES_PER_CLIENT_PER_DAY` a day) and for the whole service (`AR_AUTH_CODES_PER_DAY`). The client network is the visitor's, wherever the request passed on its way (slice 61):
  - `AR_TRUSTED_PROXIES`, the same on the API and the Console, names the machines whose word about an address is believed. When one of them hands a request over, the API walks `X-Forwarded-For` from its end over the entries that the setting names; the first other one is the visitor. What the visitor wrote into the header stands before that and counts for nothing. The attestation endpoints and the Clone Beacon count the same way. Without the setting `X-Forwarded-For` is not read, and everybody behind a proxy is one network.
  - The word `attached` stands for loopback and the private networks the machine is directly attached to, **as the machine that hands the request over, not as an entry of the header**. A proxy in a container sees some visitors as the gateway of its network, and stepping over that entry would let them choose their address. So the word is enough for one proxy. With two or more (a CDN, a load balancer, a second proxy in a container), name the networks of those before the last: `attached, 192.0.2.0/24`, and have each proxy keep the header it gets from the one before. Google Cloud's load balancer writes its own address behind the visitor's: name that address too.
  - The Console finds its visitor with the same walk and names them to the API in `X-Airverse-Client-Address`, for a sign-in by code or passkey and for a step-up by code. The API believes that header from a peer on loopback and from a trusted machine, and only when the request carries no `X-Forwarded-For`, that is, did not come through a proxy. So let `AR_API_URL` lead straight to the API and not through the proxy. Without the setting, run the Console on the API's host and have it reach the API over loopback.
  - **A proxy in front of the API must write `X-Forwarded-For` itself**, appending to or replacing what the visitor sent. Caddy and Traefik do. nginx does not until it is told: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. As it comes, it hands on what the visitor wrote, and a trusted one is believed. A proxy that cannot write the header must drop both `X-Forwarded-For` and `X-Airverse-Client-Address` from every request; all visitors then count as the proxy.
  - Never name a network that visitors sit in: whoever is in it can name any address. Visitors that a container network hands over as its own gateway (IPv6 visitors of a network without IPv6, rootless Docker) share one limit; a proxy on the host itself sees each of them.
  - An entry with a port (`203.0.113.5:4711`, `[2001:db8::1]:443`) is read without it. An entry that is no address ends the walk at the last one believed. The API prints the networks it trusts when it starts, and warns when `attached` found none but the machine itself.

## 13. Security operations

| Activity | Cadence |
|---|---|
| Attestation key rotation | Daily, automated |
| Bundle-signing key rotation | Quarterly |
| Tenant data-key re-wrap | Yearly |
| Root verification key | Long-lived; a successor is embedded in SDKs well before rotation |
| Dependency and image patching | Critical within 7 days; routine weekly |
| Vulnerability triage | Per SECURITY.md §10 |
| Abuse desk review of manual-review targets | Within 1 business day |
| Platform security monitoring review | Daily |

## 14. Operating Prove

- **Engine upgrades.** Pin the new version → run the full reference suite on `ar-range` in staging → compare RRS and Findings with the previous version → promote only when differences are explained.
- **Model changes.** A new model or model version is a configuration change: re-baseline RRS on the reference corpus, record a new configuration identifier, and show it with every score. Scores from different configurations are never compared silently.
- **Calibration.** Quarterly human red-team scoring of the reference target; divergence above 15 points opens a rubric review.
- **Sandbox images** are rebuilt weekly and on every engine change.
- **Tier scheduling.** T1 on every Build, T2 nightly on the latest Build per App, T3 before a release when requested.
- **Licences.** Engines are built from source at pinned commits; licence and usage terms are reviewed at each upgrade.

> **As built (slice 52, 2026-12-24).** The default engine is the scanner: rules in the code of the API, no child process, so nothing below about sandboxes is about it. With test accounts (slice 55) their credentials are in the memory of that process until the Campaign ends, and nowhere else: a restart of the API ends a queued Campaign with accounts as refused (`credentials_lost`), and it has to be launched again. Update the API and the Console together: a Console from before slice 57, 58, 60, 62 or 63 does not know the classes of Finding that slice added. A memory dump of the process holds them; treat one as a secret. The next note is about the scripted stand-in (`AR_PROVE_ENGINE=stand-in`) and the AI engine.

> **As built (slice 15b step A, 2026-12-02; owner's decision D-175).** No sandbox image or virtual machine exists. The engine runs in a child process of the API under Node's permission model and, wherever the host has one, inside an operating-system sandbox (macOS `sandbox-exec`; on Linux `unshare`, which CI runs in the packaged API container since slice 51, or `bwrap`, which is untested). The API tests it at start and reports one of three states as `engine_children.state` on `GET /v1/ops/prove` and on the operator page: `proven`; `wrapper_unproven` (the stand-in still runs inside the sandbox, which the test did not prove; with the reason `no_answer` the sandbox does not start and every Campaign fails, see §3.1); `no_wrapper` (the stand-in runs without one). It logs a warning for the last two. Without a sandbox the scripted stand-in still runs — an accepted gap: an unsandboxed engine child has network access (Node's permission model does not limit it) and can signal an unguarded launcher such as `npm` and open its debugger, which holds the start environment. Run the API as `node --import ./src/no-inspector.mjs --import tsx src/main.ts` from `apps/api` (directly or from the process manager), never through `npm run`, wherever its environment holds a secret. The model engine requires the proven sandbox and cannot be turned on in this version. Its spend controls exist (slice 15b step C, 2026-12-02): a dated price table (`apps/api/config/model-prices.json`), a ledger in the database that reserves the worst case of every model call before it is made, three hard caps of the operator's (`AR_PROVE_SPEND_CAMPAIGN_USD_MAX`, `AR_PROVE_SPEND_MONTH_USD_MAX` and `AR_PROVE_SPEND_LIFETIME_USD_MAX`, which never resets; 0 until set; recommended 3 / 45 / 50 for a limit of 50 USD), alerts at 50, 80 and 100 per cent of the month in the log and at the operator webhook, and the operator's model switch (`POST /v1/ops/prove/model/disable` and `…/enable`, or `/ops` in the Console). The broker keeps its own count since the API started and refuses beyond the month's cap: after a spending anomaly (every running model Campaign is stopped and nothing is reserved again): check the ledger, clear it with `POST /v1/ops/prove/model/clear-anomaly` and restart the API; once the broker's count is used up (`broker_ceiling`): check the ledger and restart the API.

## 15. Customer operations guide

The rollout that keeps customers safe — also the default path in the Console.

| Phase | Customer does | Result |
|---|---|---|
| Day 0 — Install | Add Shield in monitor mode, Guard in report-only, Harden on `balanced` for staging | First protected request visible; nothing can break |
| Days 1–7 — Learn | Review "would have blocked", tune rules, run policy simulation | Confidence in rule behaviour |
| Day 7+ — Enforce | Promote managed rules with 10 % → 50 % → 100 % rollout; set fail stance per route; enable Playbooks with a TTL | Protection active |
| Ongoing — Prove | RRS gate in CI; Pentest Campaigns against staging; weekly review | Regressions caught before release |

Rollback options, fastest first: rule to monitor (Console, seconds) → App safe mode (Console, seconds) → local Shield switch by environment variable (customer deploy) → Guard kill switch (minutes).

> **As built (slice 18i, 2026-12-17).** All four exist. App safe mode is on the Policy page of each App Environment. The Guard kill switch is on the App's Set-up page, and Guard from 0.2.0 obeys within 5 minutes. A banner on every page of the App shows a switch in force: who threw it, since when and why. Percentage rollout and the per-route fail stance do not exist yet.

## 16. Support

| Plan | Channel | First response target |
|---|---|---|
| Free | Community and documentation | — |
| Pro | Email | 1 business day |
| Business | Email and chat | 4 business hours; SEV1 1 hour |
| Enterprise | Dedicated channel, named contact | SEV1 30 minutes, 24×7 |

Targets are proposals pending the packaging decision (PRD §12). A public status page covers every SLO-bearing service.

## 17. Data operations

- Retention is enforced by time-to-live in the analytics store and nightly jobs elsewhere; defaults in SECURITY.md §8.
- Deletion and export requests complete within 30 days and produce a report.
- Regional placement is verified by an automated check that fails when tenant data is found outside its region.
- Audit logs are retained at least one year and are exportable.

## 18. Operational calendar

| Cadence | Activities |
|---|---|
| Daily | SLO and enforcement-health review; abuse queue; security monitoring review |
| Weekly | Design-point load test; dependency updates; sandbox image rebuild; false-positive review |
| Monthly | Restore test; access review; cost review; SDK adoption review |
| Quarterly | Failover drill; internal red team; RRS calibration; key rotation; break-glass test; tabletop exercise for one SEV1 scenario |
| Yearly | Independent penetration test; policy and runbook review; disaster-recovery plan review |

## 19. Launch readiness

- [ ] Every SLO has a dashboard, an alert and a runbook.
- [ ] Safe mode, kill switches and rollback exercised in production-like conditions.
- [ ] Restore test and failover drill passed.
- [ ] On-call rota staffed; escalation paths tested.
- [ ] Status page, security page, data-processing agreement and sub-processor list published.
- [ ] All release gates in QASUITE.md §16 and SECURITY.md §12 green.
- [ ] Design partners have run the customer rollout (§15) to full enforcement.
