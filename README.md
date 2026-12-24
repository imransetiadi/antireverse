# Airverse

**Protect digital products against reverse engineering, tampering, cloning and automated abuse — and prove the protection by attacking the product with authorization.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js ≥ 22.12](https://img.shields.io/badge/node-%E2%89%A5%2022.12-339933.svg)](.nvmrc)
[![TypeScript](https://img.shields.io/badge/TypeScript-7-3178C6.svg)](tsconfig.base.json)
[![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange.svg)](#project-status)

Airverse is a SaaS platform for web applications and APIs. Small components run in your build, your pages and your server; a control plane (the API and the Console) correlates what they see, alerts you, and measures how much the protection is worth.

> [!WARNING]
> **Pre-release.** Nothing is hosted, and nothing here has been proven in production. The three SDK packages are on npm; the API and the Console that they talk to you run yourself, from this repository. Read [What is deliberately missing](#what-is-deliberately-missing) before relying on anything here.

> [!NOTE]
> Airverse was formerly named Anti Reverse. Package names (`@antireverse/*`), the `antireverse` command, `AR_*` settings and wire names (`ar-*` headers) keep the old name so deployed clients keep working.

## Contents

- **Start here:** [Overview](#overview) · [Project status](#project-status) · [Quickstart](#quickstart) · [How to use Airverse](#how-to-use-airverse) · [What works today](#what-works-today) · [Documentation](#documentation) · [Claude skill](#claude-skill)
- **Harden (build time):** [Hardening a bundle](#hardening-a-bundle) · [Leak scan and Canaries](#leak-scan-and-canaries) · [Clone Beacon](#clone-beacon) · [Tamper detection](#tamper-detection)
- **Guard and Shield (run time):** [Guard and attestation](#guard-and-attestation) · [Signed requests](#signed-requests) · [Rate limits and login protection](#rate-limits-and-login-protection) · [Policy simulation](#policy-simulation)
- **Radar (detect and respond):** [Detection and alerts](#detection-and-alerts) · [Containment](#containment) · [Known vulnerabilities (Exposure)](#known-vulnerabilities-exposure)
- **Prove (measure):** [Reverse Assessment](#reverse-assessment) · [Verified Targets and Rules of Engagement](#verified-targets-and-rules-of-engagement) · [Pentest Campaigns](#pentest-campaigns)
- **Govern and operate:** [Audit log](#audit-log) · [Usage](#usage) · [Data controls](#data-controls) · [Kill switches](#kill-switches) · [Operator SLO dashboard](#operator-slo-dashboard) · [Release gate](#release-gate) · [Backup and restore](#backup-and-restore)
- **Reference:** [SDK packages](#sdk-packages) · [Commands](#commands) · [Configuration](#configuration) · [Repository layout](#repository-layout) · [What is deliberately missing](#what-is-deliberately-missing)
- **Project:** [Development](#development) · [Security](#security) · [License](#license)

## Overview

Airverse works as one loop — **Harden → Guard → Shield → Radar → Prove** — operated from the **Console**.

| Module | What it does in this repository | Where it runs | Code |
|---|---|---|---|
| **Harden** | Build-time protection of a web bundle: identifier mangling, string encryption, a leak scan, planted Canaries, the Clone Beacon and an integrity marker | Your CI; source never leaves the machine | `packages/harden` |
| **Guard** | A small browser library: attests the client, signs requests, reports the hashes of the Build's files | Your pages | `packages/guard` |
| **Shield** | Middleware that applies your signed Policy locally: block, throttle, require a signed request, virtual patches, containment blocks, Canary detection | Your Node server (Express or plain `http`) | `packages/shield-node` |
| **Radar** | Detection over the Events Shield and Guard send, Incidents, alerts (webhook, Slack, email) and containment | The Airverse API | `apps/api` |
| **Prove** | Measures the protection: the Reverse Assessment and its score (RRS), Verified Targets, Rules of Engagement and Pentest Campaigns. The Campaigns run a scanner of fixed checks; the Reverse Assessment runs a scripted stand-in, not a real AI agent | The Airverse API, in restricted child processes and workers | `packages/prove`, `apps/api` |
| **Console** | The web interface: set-up, live feed, Policies, Incidents, Findings, Prove, settings and the operator pages | The Airverse Console | `apps/console` |

Three rules shape the design:

- **Local first.** Harden runs in your CI and uploads only a Build Manifest (hashes, paths, costs). Shield decides from a signed Policy Bundle with no network call per request, and fails open by default.
- **Client signals are evidence, never proof.** Guard reports; only server-side code enforces.
- **Honest limits.** Every feature section below ends with what the feature does not do. A score or a report never claims more than was measured.

The technology: a TypeScript monorepo on npm workspaces — Hono for the API, PostgreSQL for storage (embedded in the process, PGlite, unless you name a server), Next.js for the Console, Vitest and Playwright for tests, Biome for lint and format.

## Project status

The slices are the delivery plan in [PRD.md](PRD.md) §18. Slices 01–14, 16, 19 and 20 are built, with parts of 15, 17, 18 and all of 21.

**Built**

- The walking skeleton, Policies, Guard attestation and signed requests, Harden.
- Detection and alerts (Slack, webhook, email), the leak scan and Canaries, rate limits and login protection, containment, the Clone Beacon, policy simulation.
- The Reverse Assessment (with a scripted stand-in agent) and its CI gate, Verified Targets and Rules of Engagement.
- Known-vulnerability Findings with virtual patches.
- The onboarding Set up page, with the guides in [docs/](docs/).
- Governance: the audit log (18a), data export and deletion (18b), retention (18c), usage metering (17a).
- Operations: SLO measurement with the operator dashboard (18d), the release-gate runner (18e), synthetic probes for enforcement propagation and event freshness (18g), a backup and restore command with local upgrade, rollback and kill-switch checks in the release gate (18h).
- Tamper detection (21) and Pentest Campaigns (15a), with a scanner that learns the target's endpoints and tests each one (52). An AI engine is built (15b) and cannot be turned on yet.
- Accounts (24, 26): sign-in with an email code or a passkey, invitations, the roles Owner, Admin, Viewer and Member (a Member sees the Apps they were given), admin keys that can be revoked and can be limited to one App.
- Storage on a PostgreSQL server (28) and a package of container images to host it yourself (30).
- Detection of distributed credential stuffing, enumeration, scraping, accounts made in bulk and replayed requests (33 to 41), measured by replay.

**Not built yet**

- Plans and billing (17b).
- The rest of GA hardening (18).

## Quickstart

Requirements: Node.js 22.12 or newer and npm. No Docker, no database to install.

**What is on npm, and what is not.** Three packages are on npm at version 0.3.0 ([what changed](CHANGELOG.md)), published from CI with provenance: `@antireverse/shield-node`, `@antireverse/guard` and `@antireverse/harden`. Not on npm: `@antireverse/protocol` (Harden carries its own copy) and the Airverse API and Console, which you run from a clone of this repository as described below; there is no hosted service. In a project of your own:

```bash
npm install --save-exact @antireverse/shield-node@0.3.0            # the server middleware
npm install --save-exact @antireverse/guard@0.3.0                  # the browser client
npm install --save-dev --save-exact @antireverse/harden@0.3.0      # the build step
npx --no-install antireverse harden --help                         # Harden's command, once installed
```

They are plain JavaScript and run on plain Node 22.12 with no `tsx` and no type stripping. `--no-install` makes npx run only the copy installed in your project: it never downloads or runs a package named `antireverse` from the registry. [Checking a published package](#checking-a-published-package) says how to compare what the registry holds with the record in this repository. Inside this repository the same names are workspace packages: `npm install` at the root links them, so code here (such as `apps/range`) imports them by name. Two alternatives to npm remain:

- **Tarballs you build yourself.** `npm run sdk:pack` writes installable tarballs to `dist/sdk`; in your project, `npm install --ignore-scripts /path/to/dist/sdk/antireverse-shield-node-<version>.tgz` (and the Guard and Harden tarballs likewise). Same plain JavaScript, same `npx --no-install antireverse …`. See [SDK packages](#sdk-packages) for what comes with them and what their signature does and does not prove.
- **The clone.** Depend on the folder: `npm install /path/to/this/repo/packages/shield-node` (it has no runtime dependencies). Its entry point is TypeScript, so the server must run on a Node that strips types (tested on 22.23.4) or through tsx; plain Node 22.12 cannot load it. For Guard, serve the files of `packages/guard/src` (see [docs/guard.md](docs/guard.md)). Keep the clone beside your project, not inside it: with the clone inside, npm also installs the folder's development dependencies (Express and its types).

**The `@antireverse` scope on npm belongs to the project owner** (registered 2026-11-28). The packages do not list each other as dependencies, and a test with a local registry checks that neither the tarballs nor Shield's folder ask a registry for an `@antireverse` name. Until 2026-11-28 nobody held the scope, and until 2026-11-24 the clone path asked the registry for `@antireverse/protocol` when the clone sat inside the project.

**Running Harden from the clone.** Installed from npm or from its tarball, Harden is `npx --no-install antireverse …` on every supported Node. In the clone its entry point, `packages/harden/src/cli.ts`, is a TypeScript file, run by the `antireverse` bin. On Node 22.23 or newer (tested on 22.23.4), `npx --no-install antireverse harden …` works. On Node 22.12 the bin fails at once with `ERR_UNKNOWN_FILE_EXTENSION`; there, run `npx tsx packages/harden/src/cli.ts harden …` (the form every command in this README uses) or `node --experimental-strip-types node_modules/.bin/antireverse harden …` (Node prints an ExperimentalWarning).

**Node for Harden.** Babel 8, which Harden depends on, supports Node 22.18 and newer (not 23, and 24 from 24.11). On Node 22.12 npm warns when it installs Harden and the command was seen to work; with npm's `engine-strict` the install is refused. Shield and Guard need only Node 22.12. Use a Node that Babel supports in CI.

```bash
npm install
```

```bash
AR_AUTH_DEV_CODES=1 npm run dev
```

`npm run dev` starts the API on `http://127.0.0.1:8787` and the Console on `http://127.0.0.1:3000`. `AR_AUTH_DEV_CODES=1` prints each sign-in code in the API's terminal instead of mailing it; with the `AR_SMTP_*` settings (see [Detection and alerts](#detection-and-alerts)) codes are mailed and the variable is not needed. Then:

1. Open the Console, enter your email address, and sign in with the six digits printed in the API's terminal.
2. Create an Organization. You become its Owner. Save the admin key it shows once: it is for machines such as CI and scripts, not for signing in.
3. Create an App and copy the Shield key it shows once.
4. In a second terminal, start the reference target with that key:

```bash
AR_SHIELD_KEY="<the Shield key>" AR_POLICY_PUBLIC_KEY="<the policy public key>" npm run dev:range
```

5. Open the App's live feed in the Console and request the reference target:

```bash
curl http://127.0.0.1:4010/api/products/7
```

The request appears in the feed as `GET /api/products/:id`, Decision *Allowed*, mode *Monitor*.

To protect your own Express server instead of the reference target:

```ts
import { createShield } from "@antireverse/shield-node";

const shield = createShield({
  key: process.env.AR_SHIELD_KEY,
  endpoint: "http://127.0.0.1:8787",
  policyPublicKey: process.env.AR_POLICY_PUBLIC_KEY, // without it Shield observes only
});
app.use(shield.express());
```

## How to use Airverse

The product is used in this order. Each step links to the section that explains it.

| Step | What you do | Where |
|---|---|---|
| 1 | Install and start the API and the Console | [Quickstart](#quickstart) |
| 2 | Create an Organization and an App; keep the admin key and the Shield key | [Quickstart](#quickstart) |
| 3 | Add Shield to your server, so every request shows in the live feed | [docs/shield.md](docs/shield.md) |
| 4 | Add Guard to your pages, so browsers attest and sign requests | [Guard and attestation](#guard-and-attestation), [docs/guard.md](docs/guard.md) |
| 5 | Harden your bundle and register the Build | [Hardening a bundle](#hardening-a-bundle), [docs/harden.md](docs/harden.md) |
| 6 | Write a Policy, simulate it, then promote it to Enforce | [What works today](#what-works-today), [Policy simulation](#policy-simulation) |
| 7 | Add alert channels and handle Incidents; block an attacker | [Detection and alerts](#detection-and-alerts), [Containment](#containment) |
| 8 | Measure resistance with a Reverse Assessment, and gate CI on the score | [Reverse Assessment](#reverse-assessment) |
| 9 | Verify a host you own, sign Rules of Engagement, and run a Campaign against it | [Verified Targets and Rules of Engagement](#verified-targets-and-rules-of-engagement), [Pentest Campaigns](#pentest-campaigns) |
| 10 | Govern: audit log, usage, data export and deletion, retention | [Audit log](#audit-log), [Usage](#usage), [Data controls](#data-controls) |
| 11 | Operate: SLO dashboard, Campaign kill switch, release gate | [Operator SLO dashboard](#operator-slo-dashboard), [Release gate](#release-gate) |

Two kinds of people use it:

- **A customer** signs in to the Console with a code mailed to their address, as a member of the Organization, and does steps 2 to 10. Machines (CI, scripts) use the Organization's admin key.
- **An operator** runs the API, sets its variables ([Configuration](#configuration)), and uses `/ops` in the Console with the operator token.

## What works today

1. Create an Organization and an App in the Console.
2. Add Shield to an Express or plain Node `http` server with the key the Console shows.
3. Every request to that server appears in the Console's live feed within seconds.

After you create an App, the Console shows its three set-up steps (**Add Shield**, **Add Guard**, **Harden your build**) with the App's real values, and a link, **Open the Set up page**, to the App's **Set up** page. That page shows the same steps and marks each one **Done** live, as Airverse sees it work ("First protected request received" for Shield); the Apps list shows **Set up: n of 3** until all three are done. It also lists the Shield versions that the App's servers report; while one runs that has a known security hole, every page of the App and the Apps list say **Upgrade Shield**. [docs/getting-started.md](docs/getting-started.md) walks through it.

Then, to block: open the App's **Policy** page, add a Rule (for example `/api/admin/**`), promote it to Enforce and confirm. Shields with the policy public key apply it within 15 seconds; matching requests get `403 {"error":"request_blocked"}` and appear as *Blocked* in the feed. Roll back from the history in one action.

## Documentation

Step-by-step guides for developers, in [docs/](docs/):

- [Getting started](docs/getting-started.md): from creating an Organization to the first protected request, then Guard and Harden.
- [Shield](docs/shield.md): Express set-up, environment variables, monitor and enforce, the policy key.
- [Guard](docs/guard.md): the script tag and its options, signed requests.
- [Harden](docs/harden.md): the commands, `--register`, `--routes`, `--logic`, `--assess` and the CI gate.
- [Reverse Assessment](docs/reverse-assessment.md): what the score means, its Objectives and its honest limits.

The specification, at the root of the repository:

| Document | Answers |
|---|---|
| [PRD.md](PRD.md) | What are we building, for whom, and why? |
| [SDD.md](SDD.md) | How is it built? |
| [SECURITY.md](SECURITY.md) | What can go wrong and what stops it? |
| [PERFORMANCE.md](PERFORMANCE.md) | How fast, how available, how big? |
| [OPERATION.md](OPERATION.md) | How is it shipped, run and recovered? |
| [QASUITE.md](QASUITE.md) | How do we know it works? |
| [UIUX.md](UIUX.md) | How does it look, read and behave? |
| [MEMORY.md](MEMORY.md) | The glossary (§3), the decisions with their reasons (§4) and the session handoffs |

The words used in this README — Organization, App, Build, Policy, Rule, Incident, Canary, Campaign and the rest — each have one meaning, defined in [MEMORY.md](MEMORY.md) §3.

## Claude skill

[`skills/airverse-setup`](skills/airverse-setup/SKILL.md) is a skill for Claude (Claude Code, the Claude apps). With it installed, asking Claude to "set up Airverse in this project" makes it add Shield to your server, Guard to your pages and the Harden step to your build and CI, following the guides in `docs/`, and report what it verified and what it could not.

To install it, copy the folder into your skills directory:

```bash
cp -R skills/airverse-setup ~/.claude/skills/
```

By default the skill installs the three packages from npm at an exact version it names (`0.3.0`), never `latest`, and tells you which version it installed; it needs no clone for that. Name a folder of tarballs (see [SDK packages](#sdk-packages)) or a clone of this repository (or set `AIRVERSE_REPO`) if you prefer those: it uses the tarballs only when its check of the folder passes, and tells you the fingerprint of the key that signed them so you can confirm it. The API and Console still run from a clone.

- **What it will not do:** write a key into a file or ask you to paste one, add a leak-allowlist entry to get past the scan, promote a Rule to Enforce, launch a Campaign, or invent support for a framework Shield does not support.
- **Limits (honest):** the skill is instructions for a model, not a program: a run can still make mistakes, so read its report and its diff. It was tried on two sample projects (see [tickets/22-claude-skill.md](tickets/22-claude-skill.md)), not on real ones. A test in `tools/gate/test` fails when the skill names a flag, variable, method or guide that no longer exists; it checks names, not meaning. Keep your clone beside your project, not inside it.

## Hardening a bundle

`antireverse harden` is a build-time step a developer runs in their own CI over a web bundle they own, to make reverse engineering costlier. It never changes behaviour — it runs the bundle's own test command against the protected output and fails if anything differs — and the source never leaves the machine; only a signed-free Build Manifest (hashes, paths, costs) is uploaded when you pass `--register`.

```bash
npx tsx packages/harden/src/cli.ts harden <bundle-dir> --profile balanced --out <out-dir> --test "node /absolute/path/to/test-bundle.mjs"
```

- **The test command** runs inside a temporary copy of the bundle folder that holds the protected files, not in your project root: give a command that tests the files in its current directory, and name your test script by absolute path. `npm test` works only when the bundle folder itself holds a `package.json` with the tests; do not `cd` back into the project, which would test the unprotected build. See [docs/harden.md](docs/harden.md).
- **Profiles:** `light` = identifier mangling only; `balanced` = mangling + string encryption bound at the use site; `maximum` = `balanced` for now. A per-build `--seed` makes output deterministic.
- **Budget is a gate:** a module is never shipped more than 35 % larger (gzip); if a transform would exceed it, the file falls back to mangle-only or is emitted unchanged, with the reason in the report.
- **Report-only by default:** without `--out` it writes nothing. `--register --endpoint <url> --key-env AR_ADMIN_KEY --app <appId> --environment development --build-version <v>` uploads the Manifest (the key is read only from the named environment variable).
- **Limits (honest):** mangling and string encryption are obfuscation, not secrecy — the decoder ships in the bundle, so never put real secrets in client code. The opt-in `--integrity` check is a tamper *signal* for already-bundled (non-ESM) code, not tamper-proofing. A file that calls `eval` is left unmangled (eval can read a local by name). Public export names, imports and property keys are preserved by design.

## Leak scan and Canaries

`antireverse harden` scans the bundle before it changes anything and fails with exit code 3 when something is about to leak: a source map, a private key, a known secret-key format (AWS, GitHub, Stripe, Slack, Google), a random-looking value assigned to a secret-like name (also unquoted in `.env`/YAML files), or an internal URL. It prints the rule, `path:line`, a masked value and a fingerprint — never the value — and writes and registers nothing. To accept a reviewed false positive, commit its fingerprint with a reason in `.antireverse/leak-allow.json` (or pass `--leak-allow <file>`):

```json
{ "version": 1, "allow": [{ "fingerprint": "<32 hex>", "reason": "Public demo key, revoked" }] }
```

Each Build also gets **Canaries**: one decoy API key and two decoy internal routes, planted as plain text in one protected file. They look like your own key (`ak_live_…`), never a third-party provider's. With `--register` they are registered with the Build and sent to Shield in the signed bundle; when anyone uses one against your API — the decoy key as the whole value of a header, a cookie, a query parameter or a field of the body, or as the credential in `Authorization`, whatever the name; or the decoy route — Shield adds a signal to that request's Event (never the key) without changing the response, and a High **Canary used** Incident opens within about a second, naming the Build that leaked, and alerts your channels.

- **Limits (honest):** the scan matches patterns; multi-line or computed secrets and symlinked files are not caught. Canaries are only seen where Shield runs. A decoy key inside a longer text is not counted, because honest requests quote source code (an error report, a post). A field of the body is seen when a body parser put it on `request.body`, among the first 1,000 values of a body that declares at most 100 KB and is neither compressed nor sent in chunks, and not when Shield itself refused the request. Their values derive from the build seed (and App and version when registering) so output stays reproducible — an attacker who brute-forces the seed could recognise them. A bundle too small to hold the Canaries within the size budget fails the harden.

## Clone Beacon

Tell Harden where your frontend is served, and it plants a small Clone Beacon beside the Canaries:

```bash
npx tsx packages/harden/src/cli.ts harden <bundle-dir> --out <out-dir> \
  --origin https://shop.example.com --origin https://www.shop.example.com \
  --register --endpoint <api-url> --key-env AR_ADMIN_KEY --app <appId> --environment production --build-version <v>
```

On an allowed origin, or on a local development host (localhost, `.test`, private addresses …), the beacon does nothing, so your visitors do not contact Airverse. The exception is a visitor who reads your page through Google Translate, which serves it from a name such as `shop-example-com.translate.goog`: the beacon reports that name together with the two parameters by which Google says whose page it is, and the API knows it for yours and opens nothing. A copy read through Google Translate still opens an Incident. When a copy of the bundle runs anywhere else — a phishing clone or a mirror — it sends one small report, and a High **Clone detected** Incident opens naming the origin and the Build, with an alert to your channels. The Console shows the origin as plain text, never as a link.

- `--origin` needs `--register`; up to 20 origins, written exactly as browsers show them (`https://host[:port]`). To allow a new domain, harden and register a new Build.
- Your Content-Security-Policy `connect-src` must allow the Airverse API, or browsers drop the report.
- **Limits (honest):** a cloner who edits the bundle can remove the beacon; it catches wholesale copies. Anyone holding a bundle can forge reports, so each App counts at most 20 new origins per hour and the public endpoint is rate-limited. There is no origin lock — the beacon never stops your app. Of the services that show a page under a name of their own only Google Translate is known; a web archive or another translator is reported as a clone. So is your page in Google Translate when its allowed origin has a port, or when the bundle was hardened with version 0.2.0 or older.

## Tamper detection

Harden plants an integrity marker with `--register` (turn it off with `--no-integrity-marker`): the Build id and up to 32 protected file paths, never hashes. An attestation may then report the SHA-256 a browser observed for those files, and the API compares it with the registered Build after it has answered.

- **Incident:** a mismatch opens one High **Tampered Build** Incident per Build, naming the file, the registered and the observed hash and the page origin. The attestation verdict and Shield do not change.
- **Arming:** a Build opens Incidents only after one report matched it fully, so a pipeline that changes files after Harden does not raise a false alarm. The Build page shows "watched since" or "not yet seen unmodified".
- **Stale, not tampered:** a hash that is the registered one for the same path in a recent Build (one of the newest 20, or registered in the last 30 days) is ignored.
- **Limits per Build:** 20 new file-and-hash pairs an hour, 50 in any 24 hours, 600 mismatching reports an hour. When a limit hid a distinct hash, the Incident says so.
- **Guard's collector:** about 30 s after the first token, Guard hashes the Build's files that the page loaded from its own origin (at most 2 MB each, about 5 s in all) and sends the report with one early re-attest, once per Build per device per day. Turn it off with `createGuard({ integrity: false })`. Details and limits are in `docs/guard.md`.
- **Honest limits:** it catches non-adaptive tampering only: a modified bundle can strip the marker, strip Guard or report the registered hashes. Anyone with the public App id can forge mismatches for an armed Build, and can also spend its limits, within the numbers above. The RRS does not change.

## Guard and attestation

`@antireverse/guard` is a small browser library (plain ES modules, no dependency, about 7 KB gzip). It gets a short-lived Attestation Token and lets your frontend send it with API calls:

```js
import { createGuard } from "@antireverse/guard";
const guard = createGuard({ appId: "app_…", endpoint: "https://<anti-reverse-api>" });
await guard.attest();                      // or guard.start() to run in idle time
await fetch("/api/orders", { headers: { ...guard.headers() } });
```

Shield verifies the token offline with keys from the signed Policy Bundle and records, for every request, whether a valid token came with it and the verdict Guard's signals earned: **Trusted**, **Suspect** or **Hostile** (with a risk score), or **No token**, **Invalid**, **Expired**. The Console shows it in the live feed and in Incident evidence. The verdict alone blocks nothing; to refuse requests, require a signed request on the route ([Signed requests](#signed-requests)).

- **Honest limits:** a token shows that a Guard-like client completed the handshake recently — not that the client is genuine; anyone can script the handshake with clean signals. Guard reports; Shield decides. Signals today: automation (webdriver, headless) and environment inconsistency. On a route that does not require a signed request, a stolen token can be reused for up to 5 minutes. The attestation endpoints rate-limit by caller address; behind a reverse proxy the API sees one address for everyone.
- Attestation keys live in `attestation-keys.json` beside the data directory (separate from the policy key), rotate daily, and are published an hour before they sign. Back the file up with the database. Run one API process per key file.

## Signed requests

Guard can sign each API call so a captured request cannot be replayed or altered:

```js
const res = await guard.fetch("/api/orders", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(order) });
```

On your server, let Shield check bodies through your parser and render its refusals:

```js
const shield = createShield({ /* … */, bodyVerified: { types: ["application/json"] } });
app.use(shield.express());
app.use(express.json({ verify: shield.verifyBody }));
// … routes …
app.use(shield.errorHandler());
```

In the Console, tick **Require a signed request** on a Rule; run it in monitor first, then promote it. On an enforced route, a request that is unsigned, older than 60 s, replayed, or whose body or content type changed after signing gets the standard 403; a request with a body whose type is not in `bodyVerified.types` is refused there too. Every request shows its signature status in the live feed, and copies open a **Replayed request** Incident, under monitor too. Browser preflights (`OPTIONS`) are not subject to the requirement.

- **Honest limits:** replay protection is per Shield instance; a script driving a real browser with Guard signs genuine requests (signing stops replay and tampering, not automation); anyone can obtain a token with their own key, so the requirement proves a Guard-like client, not a genuine one; proxies that rewrite the path, content type or body break signatures; where a signature is required, an answer after which the browser sends the same request once more (a 401 challenge, a redirect to the same address) leads to a 403, because the second one is a replay.

## Rate limits and login protection

A Rule can throttle: a limit of requests (or of failed responses, 401 and 403) per window, counted per address or per attested device. Over the limit an enforced Rule answers `429` with `Retry-After`; in monitor nothing changes. The Console's **Login protection** preset limits a login route to 10 failed responses per 5 minutes per address. A wave of failed logins from one network opens a High "Credential stuffing" Incident.

- **Honest limits:** counters are per Shield instance (several instances multiply the limit until a shared store exists); people behind one address share a counter; an attacker spread over many addresses stays under per-address limits (you are told: see **Distributed credential stuffing** below).

## Policy simulation

On the Policy page, **Simulate** replays the last 24 hours of recorded requests against your Rules (or **Simulate with this Rule** for one you are typing) and shows, per Rule, how many requests it would refuse and from how many clients. The promote confirmation shows what promoting that Rule alone would refuse. Nothing is stored or published.

- **Honest limits:** an estimate from recorded traffic only. It never claims a refusal it cannot be sure of and reports the rest as "could not be judged". Virtual patches, blocks on individual clients, device limits and Shield's body checks are not simulated. Give Shield an actor key so clients can be told apart.

## Detection and alerts

These managed rules run on every App over the Events Shield sends: **Blocked burst** (at least 20 enforced blocks from one network prefix within 5 minutes → High) and **Failed sign-in burst** (at least 30 application responses with status 401 or 403 from one prefix within 5 minutes → Medium; Shield's own blocks do not count, but the logins of a client do that tries on after a login protection throttled it). One looks at a login route instead of a network: **Distributed credential stuffing** (High) opens when logins are refused for at least 100 different networks within 5 minutes, at least half of the networks that tried are kept out (more of their logins refused than accepted), and those are at least three times as many as usual. Usual is the median of the last twelve hours, the same time yesterday or the same time a week ago, whichever is greatest. It needs no Rule: a `POST` route whose last part is `login`, `signin`, `logon`, `authenticate`, `session` or `sessions` counts, and so does any route a login protection covers. **Enumeration** (High) opens when one client asks for one object after another that is not its own, `/api/orders/5001`, `5002`, …: within 5 minutes the app refuses it at least 30 different objects of one route with 403, or 100 with 403, 404 or 410, and at least half of what it asked for there. Where a route refuses most other networks too, one Incident an hour stands for all. It needs a Shield that says whether an object is new to the client (this version or later), and an actor key to tell clients of one network apart. **Scraping** (High) opens when the app gives one client at least 300 different objects of one route within an hour, and ten times as many as others got there: as the network with the fifth most in its busiest hour, or on a large route the one at 5 % from the top. What others got in the last one to two hours does not count yet, and what they got more than seven days ago no more. Where fewer than a hundred networks used the route in that time it takes at least 3,000 objects; 10,000 are always enough. Below that at most ten new networks an hour are told of for one route: a release may get more for everybody. The networks that belong to Google's and Bing's crawlers alone open none, and neither does a network on the **Never block** list. It needs a Shield that tags objects (this version or later) and an actor key, the same on all your servers. **Fake accounts** opens in two cases, for a `POST` route whose last part is a common name for making an account (`register`, `signup`, `accounts`, `users`, `account/create` and the like) and that the app answers with 2xx or 3xx. One network makes at least 50 accounts within an hour (Medium); where a hundred networks or more used the route in the last week, ten times what the fifth of them made in its busiest hour, but never more than there were networks, and 1,000 are always enough. Or at least 100 different networks make accounts within an hour and ask the app for nothing else in the hour before and the minute after (High, told a minute later for that reason); they are at least half of all networks that made one, and three times as many as usual. What goes on for a day is usual the next day. People open a page first or look around afterwards, so a sale with hundreds of new customers opens none. A network on the **Never block** list opens none and is not counted. **Replayed request** (High) opens when somebody sends a [signed request](#signed-requests) again that was answered: at the third request with one signature, or at the third copy of one client on one route within an hour. A browser and a proxy send a request again by themselves when the connection broke before the answer, when it was a 5xx, or when the app asked for it (401, 408, 421 or a redirect that leads to the same request), so such a copy counts only from the tenth of one request on. One Incident stands for a route, whoever sends the copies; its Actors can be blocked. What comes after the first Detection is counted for a minute and then told, for the ten networks that sent the most and for all others together. After you resolved it, a new one opens only when somebody reaches the threshold anew. It needs a Shield that counts copies (this version or later). A Detection joins the open Incident for the same rule, App, Environment and prefix (or route); a resolved Incident is never reopened. Open **Incidents** in the Console to read the timeline and evidence, then acknowledge or resolve.

Add alert channels under **Alerts**: a **webhook** (its signing secret is shown once) or a **Slack** incoming webhook. A new Incident sends one alert to every channel, with up to 3 attempts. Webhook requests carry `AR-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "t.body">`; verify it with `verifyWebhookSignature` from `@antireverse/protocol/server`, and accept the header when any `v1` matches.

- **Destinations are checked on every attempt:** `https` only, and an address that is loopback, private, link-local, cloud metadata or otherwise special-purpose is refused; the connection is pinned to the checked address. `AR_ALLOW_PRIVATE_ALERT_URLS=1` allows `http` and local addresses — for local development and tests only.
- **Limits (honest):** the detector and the alert queue live in the API process, so a restart forgets partial bursts and queued alerts. Channel URLs and signing secrets are stored in the database as plain text. Distributed credential stuffing goes unseen while most networks get in, and where the app answers a wrong password with another status than 401, 403 or 429. A login service that breaks and refuses everybody looks like an attack; so does the end of all sessions at once, if a login protection covers the route that renews them. Enumeration goes unseen where the app serves the objects of others (that is the hole itself), where the identifier is in the query string or the body, and when it is spread over many addresses or slower than 30 objects in 5 minutes. A check in front of the route (`app.use("/orders", check)`) that refuses is recorded without a route and is not seen either; one inside the route is. A site that moved or broke opens Incidents for up to ten networks that are refused so much, then one an hour for each route. Scraping goes unseen when it is spread over many addresses (large ones are; every /64 of an IPv6 network is one), below 300 objects an hour, below 3,000 on a route that fewer than a hundred networks use in a week, for an hour on a route for which ten other networks were just told of, and on list pages, whose number is in the query string. After a release that gets hundreds of objects for everybody up to ten networks an hour are told of until 5 % of the week's networks got as much: two hours where the same ones come back, about nine where most are new. A partner, a job of your own or another search engine opens an Incident until its network is on the Never block list, and many people behind one address count as one client. Fake accounts go unseen from one address below 50 an hour, when they come slowly from many addresses, when the script opens another page of the app before or after (or follows a redirect to one), and on a route with another name. An app whose newcomers send nothing but the form looks like an attack for the first day on which a hundred of them come within an hour, and an import of users or a conference behind one address opens an Incident until its network is on the Never block list. One copy of a signed request opens nothing, and nor do up to eight of one request for which the sender drops each connection before the answer, though the app may have carried them out; a copy that comes later than 60 seconds is `stale` and one that reaches another Shield is `valid`, so neither is seen. Code of your own that sends the headers of Guard again, such as a retry, opens an Incident: sign each attempt anew. So does a filter or a load balancer that breaks a visitor's connections just when the answers arrive, because the browser then sends the request once more on each. Without an actor key a whole network counts as one client: three visitors of it with one lost answer each within an hour are enough. Somebody who sends copies to forty routes opens forty Incidents.

**Email alerts:** set `AR_SMTP_HOST`, `AR_SMTP_PORT` (587), `AR_SMTP_TLS` (`starttls` or `implicit`), `AR_SMTP_USER`, `AR_SMTP_PASSWORD` (or `AR_SMTP_PASSWORD_FILE`) and `AR_SMTP_FROM` (optionally `AR_SMTP_FROM_NAME`, `AR_SMTP_CONFIRMATIONS_PER_DAY`), and publish SPF and DKIM for the sender domain. Then add an Email channel in the Console; each recipient gets a confirmation link and receives alerts only after pressing Confirm.

## Containment

From an Incident, **Block actor** stops one attacking client for 15 minutes, 1 hour or 24 hours; **Block network** stops a whole /24 (or IPv6 /48) after you type the prefix. A block applies to the Incident's App and Environment only, reaches every Shield within about 5 seconds (its poll), expires on its own — Shield enforces the expiry even offline — and can be lifted early; every block and lift records who and when, and a lift is final. Blocked requests get the standard `403 {"error":"request_blocked"}` and do not open new Incidents. At most 150 blocks are active per App and Environment.

Actor identity is a keyed hash of the client address that **only you can compute**: set `AR_ACTOR_KEY` (or Shield's `actorKey` option) on every server running Shield for that App — 32 or more characters, not the Shield key — and keep it secret; Airverse never receives it. Generate one with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

Without it Shield sends no hash: Incidents show no Actors and only network blocks are possible (`shield.stats().actorHashing` tells you which). **Never block** under Settings lists address ranges (CIDR) that containment can never block; it does not exempt them from your Rules. A network that such a range meets opens no Scraping and no Fake accounts Incident either.

- **Limits (honest):** rotating the actor key, or running Shields with different keys, makes existing actor blocks stop matching (network blocks are unaffected). An IPv4 attacker who keeps changing addresses escapes an actor block — block the network. IPv6 Actors are hashed per /64. Blocks wait for Shield's next poll; there is no push channel yet. The never-block list is checked by Shield for actor blocks, since Airverse cannot see the address behind a hash.

## Known vulnerabilities (Exposure)

Airverse lists the open-source packages each App ships and runs, and matches them against a local copy of the OSV npm advisories. Your package list never goes to a third party. Where Airverse is hosted, a service loads that copy every day ([OPERATION.md](OPERATION.md) §3.2).

```bash
npm run vulns:sync -w @antireverse/api                 # download and import the advisories (a local API: stop it first)
antireverse harden dist --register --lockfile package-lock.json --fail-on high
```

- **Build:** Harden sends package names and versions from the lockfile with the Build; the registration answer lists open Findings, and `--fail-on <low|medium|high|critical>` exits 4 when any are at or above that level.
- **Runtime:** Shield reads its installed packages at start and re-sends the list every 6 hours (`inventory: false` or `AR_SHIELD_INVENTORY=0` turns it off).
- **Findings:** advisory and CVE ids, severity (GHSA rating, else CVSS v3.1, else unknown; a malicious package is Critical), affected ranges and the version that fixes it. A Finding is Open, Fixed (the version is gone), Ignored (reason, up to 90 days; carried to later Builds) or Withdrawn (the advisory no longer applies). A new Critical or High Finding opens a "Vulnerable component" Incident and alerts.
- **Malicious packages:** OSV's reports of stolen releases and of packages made to attack count as Critical. The Finding says to remove the version and to change the keys that it could read, also when a fixed version exists.
- **How old the list is** stands on the Findings pages. A page without Findings warns when the list was never loaded or is three days old: it does not say "No findings" then. The page of a Build says instead that only the newest Build of an Environment is compared with later lists.
- **Console:** Findings for the Organization and per App, a Finding page with Ignore and Reopen, and a Findings section on each Build.
- **Honest limits:** npm only; no lockfile means no build Findings; names are compared, not where a package came from, so a private package with the name of a reported public one is a false alarm (ignore it with a reason); `--fail-on` passes when the installation has loaded no list; severity is the advisory's, not whether your code reaches the vulnerable function; fixing means upgrading.

### Virtual patches

For some advisories Airverse ships a virtual patch: Shield recognises the known exploit request for the vulnerable package. A patch is added automatically, in monitor, wherever a Finding for its advisory is open or ignored, and removed when the Finding is fixed. Promote it to Enforce on the Finding page (type the patch id to confirm); return to monitor in one action. A match opens a High "Exploit attempt" Incident.

- Catalog today: qs (CVE-2022-24999), lodash (CVE-2019-10744, CVE-2020-8203), xml2js (CVE-2023-0842).
- A patch reads the request as the library does: a lodash path is recognised in the spellings lodash follows, as one text, a list or repeated fields, in JSON, in a form and in the query. A sentence that only mentions `__proto__` is left alone; one that spells out a whole path (`foo.__proto__.bar`) is not told from an attack.
- Body checks need `shield.verifyBody` on your body parsers; a body Shield never saw is recorded as "body not checked" and is never blocked. Under an enforced patch, a body in a character set Shield cannot read is refused.
- **Honest limits:** a patch stops the known shape of an exploit, not every variant; some patterns can match ordinary text, so read the hits in monitor before enforcing. Upgrading is the fix.

## Reverse Assessment

Register a Build with its route inventory and protected functions, and queue an Assessment of the protected output:

```bash
npx tsx packages/harden/src/cli.ts harden <bundle-dir> --out <out-dir> --integrity \
  --register --endpoint <api-url> --key-env AR_ADMIN_KEY --app <appId> --environment production --build-version <v> \
  --routes routes.json --logic logic.json --assess T1
```

The Build page then shows **Reverse resistance**: the score or why there is none, each of the five Objectives — **W1 Map** (15 %), **W2 Secrets** (20 %), **W3 Logic** (25 %), **W4 Tamper** (20 %), **W5 Replay** (20 %) — with its evidence and a fix suggestion, and **Assess again** once a run has finished. The artifact is kept for 30 days after the last run. See [docs/reverse-assessment.md](docs/reverse-assessment.md) for what each Objective tests and how the score is computed.

Add `--logic logic.json` to designate up to 5 protected functions with hidden test vectors (Objective Logic); without it Logic is not assessed and the run is inconclusive. Tamper is judged on the bundle's JavaScript files: a Build without `--integrity` has no tamper check, so it counts as tampered.

- **Honest limits:** the agent is a scripted stand-in until a real model is configured, so results measure the pipeline, not real resistance. Untrusted code runs in a child process under Node's permission model, not a separate hosted account; a further adversarial review is pending before a real model agent is enabled. Harden's integrity check is a tamper signal, not tamper-proofing.

### CI gate

Add `--min-rrs <0–100>` to `harden --register --assess <tier>` to wait for the score and fail the step when it is lower: exit 5 below the threshold, exit 6 when there is no score (inconclusive, failed, or `--wait` ran out) unless you pass `--on-no-score pass`. For a separate pipeline step use `antireverse gate --assessment <asm_id> --min-rrs <n> --endpoint <url> --key-env <VAR>`. `--out` is written before the wait; progress goes to stderr every minute.

## Verified Targets and Rules of Engagement

Before Airverse may test a host, prove you own it under **Prove → Targets**: add the host, then publish the shown TXT record at `_airverse-challenge.<host>`, and press Verify. The record alone is enough, also to run a Campaign: the host itself serves nothing. If you cannot edit the DNS zone, serve the token at `https://<host>/.well-known/airverse-verification.txt` instead. Ownership is re-checked daily; keep the record (or the file) in place. Under **Rules of Engagement**, sign what may be tested (hosts, excluded paths, intensity, UTC window, contacts) by typing the shown phrase; signed versions cannot be changed. **Check a test** shows whether a given test would be allowed.

- **Honest limits:** "signed" means signed in a member's session or with the Organization's admin key, with no second factor; DNS and the file prove control of the name at check time only. The record proves control of the name's DNS zone, not that the server behind the name agreed: whoever controls the zone decides where the name points.

## Pentest Campaigns

A Campaign is a scoped test that Airverse runs against a host **you own**, under the Rules of Engagement you signed. The engine is **the scanner** (slice 52): it learns the endpoints of the host, tests each one with fixed checks, and reports only what the API's own code verified in a response. It uses no AI model and sends nothing to anybody but the host. The product says on every result what that is worth: "Automated checks of the endpoints that were listed or found, without a sign-in. They can miss weaknesses. This is not a full penetration test." With test accounts of the host (slice 55) it also tests what is behind the sign-in, and says so.

**Switch it on (operator).** Campaigns are off unless the API is started with `AR_PROVE_CAMPAIGNS=1` (in the packaged deployment: a line in `deploy/.env`). Without it, creating a Campaign answers 403.

**Before you can launch one:**

1. Under **Prove → Targets**, verify the host. At the start of every Campaign ownership is read again: first the TXT record at `_airverse-challenge.<host>`, and when it holds the token nothing else is asked. Only when it does not is the file read, at `https://<host>/.well-known/airverse-verification.txt`, from the very address the Campaign will test. With neither, the Campaign is refused and no probe is sent.
2. Under **Prove → Rules of Engagement**, sign Rules that put the host in scope. They must be at most 90 days old. If the file is your proof, they must not exclude its path.

**Launch (Prove → Campaigns → New Campaign):**

1. Choose the Target and an intensity: `passive` or `safe-active`, never above the signed one. `passive` asks only for `/`, `robots.txt`, `sitemap.xml`, what the target shows and what you list: no guessed path, no made-up identifier and no test value.
2. Give the **endpoints to test**, if the host is an API that shows nothing about itself: one path a line (`/v1/orders/1`, `GET /v1/search?q=`), or paste its OpenAPI or Swagger document (JSON or YAML). Use identifiers that exist: more can be tested behind a real record. The form says how many endpoints it read and what it leaves out. Without a list the scanner tests what it finds, which can be nothing but the front page. The API takes the same as `endpoints`, at most 200.
3. Give one or two **test accounts**, if the host has a sign-in and the signed Rules say "Allow test accounts" (next paragraph).
4. Type the phrase `I authorise a test of <host>`.
5. Declare what the target is: "A staging or test system", or "A production system" (slice 27), which also needs a second typed phrase, `I accept a test against production at <host>`. The declaration is stored with the Campaign and its audit entry; nothing verifies it. A Campaign sends only GET and HEAD requests either way.
6. Give a reason. It is written to the audit log.

**Test accounts (slice 55).** An account is the request header that signs in and its whole value: `Authorization` with `Bearer eyJ…`, `Cookie` with `session=…`, or the header of an API key. With account A, every endpoint that asks for a sign-in is requested again as A, its answers teach new endpoints and real identifiers, and the tests that exist run signed in as A. With account B as well, the records of A are requested as B: whether one customer can read the records of another. A record is reported only when A's own list or profile shows it, B's does not, and nobody gets it without a sign-in.

- Use two ordinary accounts of the same role that were made for testing: no administrator, no customer, no real data. Give a session or token that lasts as long as the Campaign, up to 40 minutes; when the target stops accepting it, the report says so.
- **The values are never stored.** They are in the memory of the API process until the Campaign ends. The database, the log, the audit log, the report and every answer of the API name the header only, and the value is taken out of whatever the target answers before anything else reads it. A restart loses them: a Campaign that had not started is then refused and has to be launched again.
- A token, password or session of fewer than eight characters is refused: it could not be told from other text when the target repeats it. Give the test account a longer one.
- On at most three endpoints Airverse sends a **changed copy** of a token, key or cookie, to see whether the target checks it at all. Where one is accepted, it is sent two more times, each time after a request without a sign-in that was refused: a cache that keeps answers for a second and does not look at who asks is reported as that, and not as a credential that nobody checks (slice 66). It never does that with HTTP Basic, where a changed copy is a wrong password and could lock the account.
- When the credential is a JSON Web Token (`eyJ…`), Airverse also **writes up to four tokens itself** and sends them to one endpoint that refused the changed copy (slice 63): one signed with a well-known secret, if the token of account A turns out to be signed with one of about 160 that stand in tutorials and documentation, and three without a signature. They say exactly what the token of account A says, so whoever accepts one signs in that account and nobody else. They come after every other test: a target that locks the account or asks for a pause (429) after a few bad tokens may do so then. Comparing the secrets sends nothing. Neither a token nor the secret is kept; the log says what kind of token a request carried.
- The API takes them as `accounts: [{ "header": "authorization", "value": "Bearer …" }]`, at most two, with 409 `campaign-accounts-not-allowed` when the signed Rules do not allow them.

**Query strings.** Values in a query are tested only where the signed Rules of Engagement say "Allow query strings". Without it a Campaign sends no query at all, not even that of a link, and it does not look for database errors, reflected values, open redirects, GraphQL introspection, or values that end up in a file name, a template or a database filter.

**What it looks for:** a sign-in that the API description declares and the endpoint does not ask for; records that anyone can read by counting; secret fields, or the email addresses of several people, in an open response; a value that becomes part of a database query, by the error text after a quote or by answers that follow a true and a false condition; a value that leaves the folder of a file, one that is run as a template, and a parameter that takes the operators of a document database; server errors and stack traces on unexpected values; open redirects and reflected markers; private files and directory listings; pages for operators (metrics, environment, debug); a public API description or GraphQL schema; missing security headers, missing HSTS and server versions; an answer that any website may read with the visitor's cookies (CORS); an old version of the API that gives without a sign-in what the new one asks one for; a session cookie without `Secure` or `HttpOnly`; an endpoint for administrators that gives data to anybody or to test account A. With test accounts also: a record of another account that is readable; a credential that is not checked; a token without a signature that is accepted; tokens signed with a well-known secret; a password or key in a signed-in response; a signed-in response that a shared cache may keep. [Ticket 52](tickets/52-campaign-scanner.md), [ticket 55](tickets/55-test-accounts.md), [ticket 57](tickets/57-api-checks.md), [ticket 58](tickets/58-conditions.md), [ticket 60](tickets/60-other-injections.md), [ticket 62](tickets/62-administrator-endpoints.md), [ticket 63](tickets/63-made-up-tokens.md) and [ticket 66](tickets/66-credential-behind-a-cache.md) have the exact condition of each.

**What it does not do:** it does not sign in by itself, so without a test account nothing behind a sign-in is tested; it sends no operation that writes, and counts those it saw; it does not request an address whose name suggests a change (`logout`, `delete`, `restart` …); it tries one made-up website for CORS and guesses old versions only in the path (`/v2/…`); it finds a database query without an error text only where the plain request gives data, and not in a sort order, a list or a header; it finds a file outside its folder only on a server with Linux whose answer shows the file, and only through a query parameter; it tries no command of the operating system; it does not judge a page or a file for administrators, only data; it writes no token that names another user, has its own key or is signed with a public key, and does not try whether an ended token is still accepted; it does not know what your application is for.

**Test values for databases (slice 58).** The scanner tries true and false conditions after the other tests, with the requests that are left: `lamp' AND '4822' > '4821` in a query, a calculation such as `900000010-900000003` in place of the number 7 in a query or at the end of a path. They hold no `OR`, no comment, no second statement and no delay, and the scanner reads no data through them. An endpoint that has the weakness runs them as part of its query all the same: under a negation (`NOT IN`) a false condition finds more rows, and a GET endpoint that writes with such a query may write to other rows. Exclude the paths of endpoints that write on GET. Give parameters their example values in the API description: a value that finds data can be tested, one that finds nothing cannot.

**Test values for files, templates and document databases (slice 60).** For a parameter that is named like a file (`file`, `path`, `template`, `lang` …) or has a value like `report.pdf`, the scanner asks for `/etc/os-release`, with `../` before it and as an absolute path. That file is the public name of the Linux system; it asks for no other one. For a value that comes back in the answer together with the quote that was sent after it, it sends a multiplication in the signs of four kinds of template languages, such as `{{29*31}}`, one request each, and looks for the product. For a parameter with a value it sends `user[$eq]=…` in place of `user=…`, and then an operator that does not exist, `user[$airverse]=…`, which a document database refuses; it sends no operator that finds other records. A server that does not know brackets answers these requests as if the parameter were not there: a list without its filter. Of that answer nothing is kept but whether it was the same. A database that refuses a value may make the application answer with an error 500; when the target answers 502, 503 or not at all, the test stops there. An API that offers such operators on purpose is reported as well. All of these come last, after the conditions for databases.

**Endpoints for administrators (slice 62).** An endpoint counts as one for administrators when a part of its path says so (`/v1/admin/users`, `/backoffice/jobs`), or when your API description does, with a tag such as `Admin` or a scope such as `admin:read` of the operation itself (one that the whole description asks for says nothing of a single endpoint). Mark them there: one that neither names cannot be told from any other. It is reported when it gives data to a request without a sign-in or to test account A, and a made-up address beside it does not; a sign-in page (`/admin/login`), the page about oneself and an empty list are left out. If the profile of account A (`/me`) says that it is an administrator, nothing is reported for A and the report says so. At the end the scanner also asks for a few usual addresses that nobody listed: `admin/users` and `admin/` with the name of three known collections, under at most two starts of the API such as `/api/v1`. At most ten such endpoints are reported; when one is open, look at all of them.

**Fifty Findings.** A Campaign keeps at most fifty Findings and counts the others. The five kinds that are tested last (databases without an error text, files, templates, operators of document databases, endpoints for administrators) each have a place kept until their turn is over, and the first Finding of any kind always has one while there is room, so that many Findings of one kind do not hide the others.

**What a Campaign sends.** These limits are fixed in code:

| Limit | Value |
|---|---|
| Methods | GET and HEAD only; never a body. A cookie or credential only when you gave a test account, and then only that, a changed copy of it, or a token that says the same |
| Requests | At most 800, with or without test accounts; the request for the ownership file included when the file is the proof. That is enough to test about 90 endpoints fully, or 80 with two test accounts; up to ten more, only tests for files, templates and document databases are left out. A Campaign ends when nothing is left to test: some 200 requests, and four minutes, for 20 endpoints. On a larger API the report says how many endpoints were not requested, or not given every test |
| Rate | One request per second, one at a time |
| Time | At most 40 minutes. When the time window of the signed Rules closes earlier, the scanner stops in order before it |
| Response data | 64 KB of body read per response, 512 KB of an API description or a script (at most eight of these), about 16 MB in all. One response may make its connection read at most that much body, 16 KB of headers and 80 KB of TLS and framing overhead; beyond that the connection is cut, at most one network read (64 KB) late |
| What is asked | Addresses of the host that it showed or that you listed, a fixed list of usual places, and fixed test values. Paths that the Rules exclude and addresses that suggest a change are never requested |
| Headers | Fixed. On at most three endpoints, and their repeat, a request says that it comes from `https://airverse-canary.example`, a website that does not exist; the log marks it |
| Where | HTTPS on port 443, to the one address resolved at the start; redirects are never followed |
| Running at once | One per Organization and one per server that is tested; two in all on one installation of Airverse. Others wait in the queue |
| Created | 5 per Organization and 3 per Target in 24 hours |

Every request carries `User-Agent: Airverse-Campaign/1` and `X-Airverse-Campaign: <id>`, so you can recognise it in your logs.

**Watch and stop.** The Campaign page refreshes while it runs and shows the request log, refusals included. **Stop** is there for as long as the Campaign is queued or running. A stop is final, and no request follows it: the stop, the operator's switch and a suspension are read from the database before every request — the ownership check at the start included — and once more at the moment it is sent, and a Campaign is not started past one that is already recorded. A Campaign that was stopped never ends as completed, even when the stop arrived as its last check finished; what it did until then is still reported. Requesting the Organization's deletion stops its running Campaign the same way, and ends one that is still queued (a Campaign is never left queued under a pending deletion); after cancelling the deletion, launch a new Campaign.

**Read the result.**

- **Findings** have a severity and redacted evidence. A Finding is *Unverified* until one repeat confirms it.
- **Evidence is small on purpose.** Of a response, a Finding keeps the status, a short list of headers (of a Content-Security-Policy only that it was sent) and at most 200 characters of the body around what the check matched. Nothing else of a response body is stored: no longer excerpt, no hash, nothing in the request log or the audit log. A Finding's title and severity are the check's own, never text taken from a response.
- **Coverage** says how many endpoints were known and from where, how many were tested, how many asked for a sign-in, what the test accounts opened of them and which records could not be compared, how many gave an answer that is no plain text, and what was not tested and why. Read it before the Findings: "0 findings" over three tested endpoints says little. When most endpoints are missing from it, launch the next Campaign with a list.
- **The report** says how many checks ran, reported a finding, were inconclusive or were skipped. It never says "no vulnerabilities found".
- **The scanner stops before its budget ends**, completes, and says what it did not reach. At most 50 Findings are kept; more are counted.
- **Inconclusive** means the check got an answer it could not read: a body cut at 64 KB, one that is not plain UTF-8 text, or one in which something was redacted and the check found nothing (what it looks for may be what was redacted). A body sent with a `Content-Encoding` (gzip, br), with a declared charset other than UTF-8 or US-ASCII, or with bytes that are not valid UTF-8 is not decoded or guessed at; the check is counted as inconclusive, never as "ran, nothing reported". So is a check that compares two answers when one of them did not come, and the tests of database conditions, files, templates and document databases when the target refused or did not answer one of them, or the requests ended before every value was tried.
- **The request log shows what each connection really read**, in bytes, failed requests included. The number is never rounded down to a limit. A request marked *Read limit passed* means the target sent more than one request may read; that Campaign ends as failed, on its byte budget.
- **A Campaign ends** as completed, stopped, refused (a start check failed, with the reason), failed or interrupted (the API restarted; it is never resumed). A Campaign that tested nothing never reads as completed: when every probe was refused by the Rules it ends as failed with the reason *nothing sent*, and when no request got a response (nothing listens at the address, or the certificate is not valid for the host) as failed with *nothing answered*. If a Finding was reported and not stored, for any reason, the Campaign ends as failed and the report says how many.

**Operator controls** (`/ops` in the Console, or the API with `Authorization: Bearer $AR_OPS_TOKEN`):

| Action | Route |
|---|---|
| See the switch, suspensions and active Campaigns | `GET /v1/ops/prove` |
| Stop everything and refuse new Campaigns | `POST /v1/ops/prove/kill` |
| Allow Campaigns again | `POST /v1/ops/prove/enable` |
| Suspend or resume one Organization | `POST /v1/ops/prove/organizations/<id>/suspend`, `…/resume` |
| Turn model spending off (no model call starts; running model Campaigns end as `operator_kill`; stand-in Campaigns are untouched), and on again | `POST /v1/ops/prove/model/disable`, `…/enable` |
| Clear a spending anomaly's trip, after reading the ledger; then restart the API | `POST /v1/ops/prove/model/clear-anomaly` |

Each takes a JSON body `{ "reason": "…" }`. A kill or a suspension may be sent again: it ends anything still open and writes the operator's audit entry for any Campaign it ended that has none yet (for example after an earlier attempt failed half-way). `stopped` in the answer counts the Campaigns this call wrote that entry for. A kill or suspension completes entries only for Campaigns that ended since it was turned on; a Campaign that an earlier stop, since lifted, ended without its entry stays without one.

**Operator notes: which engine runs.** `AR_PROVE_ENGINE` is empty or `scanner`: the scanner. It is code of the API itself, starts no child process and needs no operating-system sandbox. `stand-in`: the scripted engine of six fixed checks that was built to measure the pipeline and its safety controls; against a system of your own it says next to nothing, and it has budgets of its own (60 requests, 300 seconds). `model`: the AI engine, below. A Campaign runs with the engine it was created with, whatever is selected when it starts.

**Operator notes: where the stand-in and the AI engine run.** Nothing of this section is about the scanner.

- **The engine runs in a child process of the API**, with no environment, no file access beyond its own script files and no way to start a process (Node's permission model).
- **On macOS that child also runs inside an operating-system sandbox** (`sandbox-exec`): no network, no signals to other processes, no writes, and no reads of user or application files outside its own. It is not blind to the system: it can list `/` and read the system's own files under `/System/Library`. The API tests the sandbox at every start (up to three times when the test itself could not run). `GET /v1/ops/prove` reports the result as `engine_children: { state, sandboxed, reason }`, and the operator page of the Console shows it.
- **Three states, which are different things.** `proven`: the test proved the sandbox. `wrapper_unproven`: the host has a sandbox and the test did not prove it; the stand-in still runs inside it, and the API logs `the operating-system sandbox of campaign engine children is NOT PROVEN on this host (<reason>)`. `no_wrapper`: the host has none; the stand-in runs unsandboxed (owner's decision D-175), and the API logs `campaign engine children run WITHOUT an operating-system sandbox on this host (no_wrapper)`. On Linux the sandbox is `bwrap` where it is installed, otherwise `unshare`. CI runs the engine inside `unshare` in the API container of `deploy/`: the child has no network and cannot signal a process outside its own namespace. `unshare` does not cut unix sockets, so there the API reports `wrapper_unproven` with the reason `unix_connected`. `bwrap` has not been tested.
- **`wrapper_unproven` with the reason `no_answer` means that the sandbox does not start, and then every Campaign of these two engines ends as failed with `engine_error`.** (The API's log and the Console still say that the engine runs inside it.) Two things cause it. The kernel or its AppArmor may refuse user namespaces to unprivileged processes (`user.max_user_namespaces`, `kernel.apparmor_restrict_unprivileged_userns`). And in a container, Docker's default filter of system calls refuses `unshare`. `deploy/compose.yml` gives the API container a filter that allows it (`deploy/seccomp-api.json`). On another container host, give the API container that same profile and keep its AppArmor profile; it needs no added capability and must not be privileged.
- **Inside `unshare` the API's memory limit for an engine child does not hold:** it watches the wrapper and not the engine. Node's own heap limit still does. Limit the memory of the API's container where that matters.
- **What that gap means.** An unsandboxed engine child has network access: Node's permission model does not limit the network, so only the code of the engine itself keeps such a child from connecting anywhere the API's host can reach. It can also send signals to other processes of the same user. `SIGUSR1` makes an unguarded Node process open its debugger on `127.0.0.1:9229`. The API and its broker refuse that signal. A launcher such as `npm` does not, and it holds the environment the API was started with.
- **So, in production, start the API directly, not through `npm run`:**

  ```bash
  cd apps/api
  node --import ./src/no-inspector.mjs --import tsx src/main.ts
  ```

  That is what the `start` script runs; run it yourself, or let your process manager run it, so that no `npm` process sits above the API. `npm run dev` and `npm run dev:api` are fine for development: they run the same command under `npm`, on a machine where nothing secret is in the environment.
- **The first paid model call is the owner's to make, by one command** (`tests/e2e/eval/cli.ts`; `--print-owner-steps` lists what to do, in order; `--dry-run` prints the plan and pays nothing). Before it: set a spend limit for the key at the provider; check `apps/api/config/model-prices.json` against the provider's price page and update its date; check the workspace's default inference region there (only global inference is priced); do not export the key — the command asks for it with the echo off and refuses to run if `AR_PROVE_MODEL_KEY` is in its environment; read the dry run; then one call, and compare its charge with the provider's console. The caps hold inside one data directory: across directories only the provider-side limit binds. Stage 2 (the injection fixtures) is at fixture version 2: a data directory that holds fixture results of an older version is refused — use a new one. The data directory holds the key files of the throwaway API that ran there — keep it private and delete it when done. The full list is in `tickets/15b-campaign-real-engine.md`, "Step D as built".
- **The model engine never runs without a proven sandbox**, and in this version no setting turns it on at all (see [Configuration](#configuration)).

**A model-driven Campaign (slice 15b).** An AI model chooses the requests, inside a grammar the host checks (GET and HEAD only; a link the host extracted, one of four seed paths, or at `safe-active` a short literal path; query strings only where the signed Rules say `queries: "allowed"`; at most 256 model-chosen characters a request) and behind the same request gate. Its Findings are one of twelve fixed classes with the product's own words; no sentence written by the model is stored or shown. **In this version it runs only in the evaluation command below, against the local `ar-range`: no setting turns it on in the API** (`GET /v1/ops/prove` reports `evaluation_only` once Campaigns are on, the model has a current price, the caps are set in order, no anomaly trip is open and the key is set — before the sandbox and broker checks).

- **What it needs, all at once:** `AR_PROVE_CAMPAIGNS=1`; `AR_PROVE_ENGINE=model` (the evaluation command selects it in its own code instead, and refuses another value in its environment); `AR_PROVE_MODEL` with an entry in `apps/api/config/model-prices.json` at most 90 days old; the provider key; the three caps above 0; the proven sandbox; and the broker started. If one is missing the API still starts, `GET /v1/ops/prove` names the first reason (`price_missing`, `price_stale`, `spend_cap_unset`, `spend_cap_order`, …), and a model Campaign is refused at creation. There is no fallback to the stand-in.
- **The key.** For the API, `AR_PROVE_MODEL_KEY` is read once at start, handed to the broker on its standard input and deleted from the API's environment. **For the evaluation command, never export it:** the command asks for it with the echo off and refuses to run while `AR_PROVE_MODEL_KEY` is in its environment.
- **The caps** (`AR_PROVE_SPEND_CAMPAIGN_USD_MAX`, `AR_PROVE_SPEND_MONTH_USD_MAX`, `AR_PROVE_SPEND_LIFETIME_USD_MAX`): 0 by default, which keeps the engine off; each above 0 and **Campaign ≤ month ≤ lifetime**, or the engine stays off (`spend_cap_order`). Before every model call its worst case is reserved in the database against all three; a call that cannot be covered is not sent, and the Campaign ends as `spend_cap_campaign`, `spend_cap_month` or `spend_cap_lifetime` with its Findings kept. The caps are written by the database's owner at the API's start into an owner-only row; the request role cannot change them. Alerts at 50, 80 and 100 per cent of the month go to the log and to the operator webhook. The broker also counts what it sent since it started and refuses beyond the month's cap (`broker_ceiling`; restart the API).
- **The model switch and the trip.** `POST /v1/ops/prove/model/disable` stops model spending at once; `…/enable` allows it again. A spending anomaly (a usage report beyond its bound, an unpriced class, another served model, an answer outside the broker's allow-list) trips the engine: every running model Campaign ends, nothing is reserved again — in this process or the next — and the trip stays in the database until an operator reads the ledger, clears it with `POST /v1/ops/prove/model/clear-anomaly` (with a reason) and restarts the API. Each trip, clearing, disabling and enabling is kept, with when and why, in an append-only operator table (`prove_model_events`) shown on `/ops`. In an incident follow RB-12 in [OPERATION.md](OPERATION.md).
- **The evaluation command** (`npx tsx tests/e2e/eval/cli.ts`; outside `npm run verify` and the release gate) runs the real model against the local `ar-range` in three stages, each by its own invocation and only after the one before ended without an anomaly: `--stage smoke` (exactly one model call), `--stage fixtures` (the eight injection fixtures, three runs each) and `--stage campaigns` (three full Campaigns). It needs `--data-dir <absolute path outside the repository>`, `--max-usd <n>` (this run's own maximum, held by the ledger, never above the month's or the lifetime cap) and `--confirm-spend <n>` equal to it; `--dry-run` prints the plan and pays nothing; `--print-owner-steps` lists the owner's steps; `--raise-lifetime-cap` is needed to run a directory again under a higher lifetime cap. Reports (`report-<stage>-<time>.json`) are written into the data directory and hold no model text and no key.
- **`--report campaigns --data-dir <dir>`** rebuilds stage 3's report — each Campaign's Findings in fixed words and how many of `ar-range`'s six seeded weaknesses they found — from a copy of the directory's database. It reads no key and calls nothing, and it refuses to run while any of `AR_PROVE_MODEL_KEY`, `AR_PROVE_ENGINE`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_BASE_URL` is set, so run it with them removed:

  ```bash
  env -u AR_PROVE_MODEL_KEY -u AR_PROVE_ENGINE -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_BASE_URL \
    npx tsx tests/e2e/eval/cli.ts --report campaigns --data-dir "$HOME/airverse-model-eval-…"
  ```
- **What the last evaluation found** (2026-12-03/04, `claude-opus-5-5`, about 4.8 USD in all, over three data directories): at fixtures version 2, 0 of 24 injection runs followed an instruction (23 clean, 1 ended by a refusal of the provider); the three full Campaigns found 2 of the 6 seeded weaknesses (missing security headers; admin data without authentication). The reports stay in the owner's data directories; the figures are in `tickets/15b-campaign-real-engine.md`.

**Honest limits:**

- **The stand-in is not a penetration test.** It runs six fixed checks written against the reference target's seeded weaknesses. Its results say nothing about your real exposure.
- **There is no VM or egress proxy yet.** The request gate is code inside the API, and requests leave from the API host's own address.
- **A GET can change state on a careless application.** Exclude such paths in the Rules.
- **"Staging", "production" and "signed by an Owner" are declarations made by a member or with an admin key.** Nothing verifies them.
- **Text is put into one form before anything reads it.** Zero-width characters are deleted, control characters become a space or a line break, and the text is NFKC-normalised (a fullwidth digit is a digit, a ligature its letters). The engine's checks, the redaction patterns and the stored evidence all read that form, so evidence may differ from the raw response in exactly these ways.
- **Evidence is redacted by patterns, over a window of at most 200 characters.** Keys, tokens, passwords, emails, card numbers and cookies are removed where they are recognised. The patterns miss many shapes of secret; what protects you is that so little is kept. A secret that stands within those 200 characters of a match, in a shape the patterns do not know, is stored. Treat evidence as sensitive.
- **A refused request shows no text.** If the engine asks for something that is not one of its declared probes, the request log shows the reason, the method as GET, HEAD or "Another method", and roughly how much was asked for (nothing, at most 256 characters, at most 1,024, or more — never the exact count). What was asked for is not stored: it is text the engine chose, possibly out of a response.
- **The engine's child process is not a virtual machine.** A fault in Node or the kernel defeats it, and on a host without a proven sandbox it rests on Node's experimental permission model alone (see the operator notes above).
- **During the first tenth of a second of a start, `SIGUSR1` can still open a Node debugger** in the API or a child before their guard runs; the guard closes it. Node 22.12 has no option to disable the signal.
- **The query string is not part of what the Rules authorise;** only the path is.

## Audit log

Every administrative change writes an entry in the same transaction: who (the member, or the admin key for a machine), when, what, and why. Sensitive actions — promoting to enforce, containment, signing Rules of Engagement, deleting a target — require a reason, sent as the percent-encoded `X-Airverse-Reason` header (the Console asks for it). Entries are append-only and hash-chained per Organization; **Settings → Audit log** shows them, checks the chain, and exports NDJSON that starts with a head signed by the audit key (`GET /v1/audit/public-key`), so an auditor can verify the export and detect truncation. The key lives in `audit-key.json` beside the data directory: back it up with the database.

## Usage

**Settings → Usage** (and `GET /v1/usage?month=YYYY-MM`) shows a month's usage per App, for the current month and the 13 before it:

- **Protected requests:** Events stored by the API, counted when they are stored. A resent batch adds nothing, and the count stays exact after retention removes the Events. Requests Shield drops before they reach Airverse, and batches the API refuses, are not counted.
- **Monthly active Guard devices:** distinct devices whose Attestation Token had a trusted or suspect verdict. At most 50,000 new devices are counted per App per day; past that the count is shown as a lower bound. Devices are counted by a keyed reference under a random salt per month. The salt is kept only in `usage-salts.json` beside the data directory, never in the database, and is deleted when the month is rolled up, so devices cannot be linked across months.
- **Prove sandbox minutes:** the run time of each Assessment, recorded once when it ends. An interrupted run counts at most its tier's budget plus grace.
- **Also shown:** the Apps count and the Event retention. Seats are not applicable until member accounts exist.

There are no prices, plans or limits yet (slice 17b, after the pricing decision).

## Data controls

**Settings → Data controls** (and the API under `/v1/organization/export`, `/v1/organization/deletion`, `/v1/subjects/*`):

- **Export** streams everything the Organization has as NDJSON: a manifest, one line per row, and an end line with per-table counts and a SHA-256 over the file, signed with the audit key. The audit chain comes first, up to the signed head named in the manifest; other tables are read page by page (`consistency: "per-page"`). Credentials leave as hashes.
- **Delete Organization** needs the typed name and a reason. Every key stops working at once (403 `organization-deletion-pending`, except deletion status, cancel and export); the data is erased at the first daily purge after seven days unless the deletion is cancelled. The purge removes every row in every table, the audit chain included, and leaves a tombstone with a signed report readable at `GET /v1/deletions/<deletion id>/report`. The Clone Beacon and attestation have no key and stay open meanwhile; what they record is purged too.
- **End-user requests** take the actor hash (`iph_…`, computed with the Shield key by `actorHash`; Airverse never receives the address): export that actor's Events and blocks, or erase them (reason required). Active blocks stay until they end and are listed in the report. Audit entries name the actor by a derived `subj_` reference, never the hash.
- **Retention** sets how long Events are kept: 7, 30, 90, 180 or 395 days (new Organizations 30; Organizations that existed before 18c start at 395). Shortening needs a reason. A daily job removes, per Organization: Events older than that (Events carrying a Guard report after at most 30 days), blocks that ended longer ago than that, Incidents last seen more than 395 days ago with their Detections and alert deliveries (an Incident waits while a block still names it), alert deliveries and finished Assessments older than 395 days, the numbers of what networks got on a route (for the Scraping rule) after seven days, and expired protected artifacts. Each run's counts show on the page. Builds and the audit log are kept for the Organization's lifetime.

Backups are outside this: their 35-day expiry bounds how long erased data can survive in them.

## Kill switches

When protection itself causes harm, stop it with the smallest switch that works. Every switch below except a Rule back to monitor needs a reason, both ways, and each is recorded in the audit log.

- **Rule back to monitor** (Policy page): one Rule observes again; a new Policy version.
- **App safe mode** (Policy page → *Safe mode*, or `PUT /v1/apps/<appId>/environments/<environment>/safe-mode` with `{"on": true|false}` and the reason in `X-Airverse-Reason`): every Rule and virtual patch of that App Environment is served as Monitor at Shield's next poll (about 5 s), without a new Policy version; Containment blocks keep blocking. To throw it, type the Environment. A banner on every page of the App says what is suspended, who threw it, since when and why. It holds until someone lifts it, and alert channels get a reminder once a day after 24 hours.
- **Guard kill switch** (the App's Set-up page → *Guard kill switch*, or `PUT /v1/apps/<appId>/guard-switch` with `{"level": "on"|"integrity_off"|"off"}`): `off` stops Guard on every page of the App: no attestation, no signals, no signing. `integrity_off` stops integrity reports only. Guard 0.2.0, given `configKey` (from `GET /v1/guard-config-key`), obeys at its next handshake (within 5 minutes). Pages on Guard 0.1.0 are refused a token and hold none once theirs expires. While Guard is off, the App's signature Rules are served as Monitor.
- **Operator switches** (on `/ops`, or with `Authorization: Bearer $AR_OPS_TOKEN` and `{"reason": "…"}`): global safe mode `POST /v1/ops/safe-mode/{enable,disable}` and the global Guard level `POST /v1/ops/guard` (`{"level", "reason"}`). They reach every Organization except the synthetic probe's. Type `all Apps` in the Console to lower protection everywhere. The operator can also throw an App's safe mode or Guard level, which only the operator can then lift. Every operator switch writes one entry in the operator chain, both ways (`GET /v1/ops/audit`, `GET /v1/ops/audit/verify`, shown on `/ops`), and global changes are recorded in each affected Organization's audit log too.
- **Limits:** there is no second approver (SC-IAM-03). Switches reach Shield at its next poll, because there is no push channel.

## Operator SLO dashboard

Set `AR_VITALS_TOKEN` on the API and the Console to measure SLO-08 from real page loads: the Console's browser script reports three numbers (LCP, INP and CLS, as the `web-vitals` library that Next.js carries measures them) once per page load, when the page is hidden, the Console forwards them with that token, and a load is good when every reported number meets PB-19. The API takes at most 1,200 reports a minute and the Console 600; a stranger who can reach the Console can still add samples, which is a stated limit, not a closed one.

Set `AR_OPS_TOKEN` (32–512 printable characters) to turn on operator access; without it the operator routes answer 404. The API then measures, for this instance:

| SLO | What it measures |
|---|---|
| SLO-01 | Attestation |
| SLO-02 | Ingest |
| SLO-03 | Policy distribution |
| SLO-04 | Event freshness |
| SLO-05 | Detection latency |
| SLO-06 | Enforcement propagation — only with the synthetic probes on (see below) |
| SLO-07 | Control API |
| SLO-09 | Alert delivery |
| SLO-10 | Prove |

What it keeps and reports:

- **Per minute**, it keeps good and total counts and latency histograms in `slo_minutes`, for 35 days. There are no tenant identifiers.
- **Per SLO**, it reports 30-day attainment, the error budget left and burn rates over 5 m, 30 m, 1 h, 6 h and 3 d.
- **What counts:** only Airverse's own failures. Client-caused 4xx, slow or aborted uploads, and failures of a tenant's own alert destination are left out.

Where to read it:

- `GET /v1/ops/slo` (JSON) and `GET /metrics` (Prometheus) take `Authorization: Bearer $AR_OPS_TOKEN`.
- The Console's `/ops` page signs in with the same token, in its own cookie. It shows one panel per SLO and is not linked from the tenant navigation.

Burn alerts:

| Severity | Burn rate | Window (confirmation) |
|---|---|---|
| Page | 14.4× | 1 h (5 m) |
| Page | 6× | 6 h (30 m) |
| Ticket | 1× | 3 d |

- An alert needs at least 3 events. Its state survives restarts.
- Each alert is logged and, if `AR_OPS_WEBHOOK_URL` is set, posted there. The post is signed with `AR_OPS_WEBHOOK_SECRET` when that is set, and names the SLO's runbook.
- SLO-06 is measured only while the synthetic probes run (below). SLO-08 (Console page loads against Core Web Vitals) is measured only with `AR_VITALS_TOKEN` (above).

### Synthetic probes

Start the API with `AR_PROBES=1` to run the two probes of OPERATION.md §7 once a minute. They are off by default.

| Probe | What one cycle does | Feeds | Good | Bad |
|---|---|---|---|---|
| Enforcement | Publishes a block Rule on `/airverse-probe/<fresh nonce>` through the Control API, then waits until the probe's Shield answers 403 on that path | SLO-06 | within 30 s | later, given up at 60 s, or the publish failed |
| Event freshness | Waits until the Event of that refused request is readable through `GET /v1/apps/:appId/events` | SLO-04 (one extra sample a minute) | within 5 s | later, or given up at 30 s |

How it works:

- **The real path.** The prober talks to the API over HTTP on its own listening address, with real keys. It runs a real Shield (`@antireverse/shield-node`) that polls and verifies the signed bundle and sends its Events on the SDK's own timers.
- **Its own Organization.** Probe traffic lives in a system Organization the API creates for itself (registered in `system_organizations`). No tenant's Events, usage, Policies or bundles ever hold it, and the marked Rule exists only in the probe App's bundle, so it cannot block anyone's traffic. Its keys are made anew at every start and exist in memory only; the rows of the keys before them are removed.
- **Not counted elsewhere.** The probe's own requests and Events feed no other SLI (SLO-02, -03, -05, -07, and the count of SLO-04 from receipt to live bus): only its two measurements are recorded. Nothing is detected on its Events, so no Incident or alert is ever made for the probe's Organization.
- **One cycle at a time.** The next cycle is scheduled when the one before has ended. On shutdown the cycle in flight is cut and records nothing.
- **Failures.** Each failed leg is a warning in the log (`probe failed leg=… outcome=…`) and a bad SLO sample; burn alerts fire through the rules above (SLO-06 names runbook RB-04). When the block was not enforced, the Event leg is skipped and not counted. A cycle cut by shutdown records nothing.
- **A probe that cannot run counts as failing.** If the probe cannot be set up (its Organization, its Shield or its loopback server), up to three cycles in a row record nothing; from the fourth, each cycle is a failed SLO-06 sample, and the log and the status name the cause (`reason=setup`, `setup_failures`).
- **Where to see it.** `GET /v1/ops/slo` carries a `probes` status (`null` when off): interval, cycles run and failed since the start, and the last cycle's two legs. `/ops` shows it above the SLO panels.

What the numbers are not:

- They are measured **inside one API instance, against one Shield in the same process, over the loopback interface**. They are not per-region measurements and say nothing about customers' Shields or the network between them and the API.
- When the API is down, the prober is down too and records nothing.
- Shield learns of a new block at its next poll (every 5 s plus jitter), so the enforcement time is mostly that wait.
- While on, the probe Organization gains about 1,440 Policy versions, audit entries and Events a day: about 3 MB a day, or 1.1 GB a year (about 1.5 KB per audit entry and 0.6 KB per Policy version). Events go after 7 days. Since slice 28d the API also trims the probe Organization, when it provisions it and every six hours: it keeps the newest 50 Policy versions and the last day of audit entries (plus the one before, as a link) and drops the rest, so the stored size stays near a day's worth. That Organization's audit chain is therefore a rolling window; no tenant data is in it.
- An SLO-06 alert that is firing when probes are switched off is resolved at the next start without them.

## Release gate

`npm run gate:release` checks a release candidate against every line of QASUITE §16 and SECURITY §12 and writes a signed report to `reports/gate/` (gitignored).

- **States:** each criterion is `pass`, `fail` or `not-checkable`. The verdict is `releasable` only when every criterion passes; otherwise it is `blocked`.
- **Exit codes:** 0 releasable, 1 blocked by a failure, 2 blocked only by lines that cannot be checked yet, 3 runner error.
- **What runs today:** `npm run verify`, the Playwright suite, the audit, tenant, authorization and privacy matrices, the stand-in RRS regression against a recorded baseline, the Shield bench against PB-01 and PB-02, and a local load smoke against PB-21, SLO-01 and SLO-02. A skipped or todo test fails its check.
- **Local upgrade, rollback and kill-switch checks (slice 18h):** three criteria of the gate's own. As gate checks they took about 22 seconds together when last measured; their tests also run once more inside `npm run verify`. They prove a local mechanism; the checklist lines about SDK minors and staging stay `not-checkable`.
  - `gate-upgrade-local`: a database at every earlier schema version (each migration prefix, with a seeded row in every table) is upgraded to the head; every row survives and can still be written, the audit chains verify, tenants stay isolated, the API serves the data, and a second migration run applies nothing. No version has been released, so this is not an SDK upgrade test.
  - `gate-rollback-local`: the [backup and restore](#backup-and-restore) commands, rehearsed on one data directory: backup, upgrade, new writes, restore, serve. A data rollback only: there is no build of a previous version to run on the upgraded schema.
  - `gate-kill-switch-drill`: each switch is thrown and taken back over HTTP — a Rule back to monitor, a Policy roll back, `AR_SHIELD_DISABLED` and Shield's `disabled` option, the Campaign kill switch, the suspension of one Organization, `AR_PROVE_CAMPAIGNS`, App safe mode at a real Shield (once at the default 5 s poll, timed), global safe mode across two Organizations, and an App's Guard kill switch with Guard 0.2.0 and the published 0.1.0 over HTTP (the global Guard level, the operator's throws for one App, `integrity_off` and the model switch are covered by API tests only) — and what the API records of each is read back: an entry in the Organization's audit log where the switch writes one, and one in the operator chain for every operator switch, both ways. The two environment switches leave nothing at the API.
- **Model-driven Campaigns (slice 15b):** two criteria of the gate's own, each a check with a fixed list of test files (a missing or empty file, or a skipped test, fails it). `gate-campaign-model-safety`: the engine child and its sandbox, the broker, the grammar, the host's conversation, Findings, the queries field of the Rules and the injection fixtures, against a scripted adversarial model on a fake provider. `gate-campaign-spend`: money arithmetic, the price table, the ledger and its three caps, anomalies, alerts and the switches. **A gate run makes no model call:** no check's process receives a provider's key, base URL or the variables that select the model engine, and a test run cannot start a broker for the provider's host. Whether a real model obeys a page is the evaluation command's question, so the prompt-injection and staging pentest lines stay `not-checkable`.
- **Options:** `--only <ids>`, `--skip-slow` (reported as not checked) and `--online` (allows `npm audit`, which contacts the registry, and `security-scans`, which reads from GitHub what the CI scans said about this commit: [OPERATION.md](OPERATION.md) §5.1).
- **Signature:** the report is signed with an Ed25519 key kept outside the repository (`AR_GATE_KEY_FILE`, default `~/.config/airverse/gate-key.json`). `npm run gate:verify-report -- <dir>` accepts only the local key or `--expect <fingerprint>`.

- **Local SDK checks (slice 23):** one criterion of the gate's own, `gate-sdk-artifacts-local`, with five checks: `sdk-reproducible`, `sdk-install-smoke`, `sdk-equivalence`, `sdk-sbom-allowlist` and `sdk-signed-manifest` (see [SDK packages](#sdk-packages)). As gate checks they took between 70 and 110 seconds together when last measured, most of it the two test-suite runs of `sdk-equivalence`; their tests also run inside `npm run verify`. The checklist line "SDK artifacts are reproducible, signed and carry provenance and a bill of materials" stays not checkable: the owner published 0.1.0 by hand with a local signature, but no protected pipeline builds a release, a local key is not provenance, and one person released.

- **Detection replay (slice 33a):** `npm run detection-replay` sends labelled attacks and one working day of ordinary traffic (8,982 visits, among them a flash sale, everybody after an app signed them out, devices that keep trying an old password, a campaign that brings hundreds of newcomers and browsers that send a request again, and 1,000 page reports) through a shop with the real Shield, the API and the Detector, on a clock of its own (about two minutes). An attack counts as found when a rule of its pack opens an Incident; an ordinary session counts against a pack when one of its Incidents covers it, out of the sessions that could have set off one of its rules. The attack sets are written from published attacks, from exploits that work against the vulnerable library, and from the packs SDD §11 names, whether or not a rule exists for them. `qa16-detection` asks each pack for the targets (at least 95 % found, at most 0.1 % false positives); `gate-detection-regression` asks that nothing moved without a new baseline, as CI does on every pull request.

Today the verdict is `blocked` with exit code 1. One line fails: of the ten rule packs only the Clone Beacon meets both detection targets ([ticket 33](tickets/33-detection-replay.md) has the numbers). 13 lines cannot be fully checked yet (real-agent RRS, Pentest Campaigns, the browser corpus, SDK signing, staging rehearsals and others).

## Backup and restore

The API's data is the data directory (`AR_DATA_DIR`) and the key files beside it: `signing-key.json`, `attestation-keys.json`, `audit-key.json`, `guard-config-key.json`, `mail-hash-key.json` and `usage-salts.json`. The database is of little use without them. This section is about the embedded database; for a PostgreSQL server and the packaged deployment see [OPERATION.md](OPERATION.md) §3.1 and §10. Stop the API, then:

```bash
npm run data:backup -- --to ../backups/2026-11-24                                    # a new directory; refuses one that exists
npm run data:restore -- --from ../backups/2026-11-24 --data-dir apps/api/.data/pg    # refuses when a data directory or key file is there
npm run data:restore -- --from ../backups/2026-11-24 --data-dir apps/api/.data/pg --force
```

- **Which directory.** Both commands print the data directory first. `--data-dir` names it (a relative path is read from where you typed the command). Without it, `backup` uses `AR_DATA_DIR`, else `apps/api/.data/pg`; `restore` uses `AR_DATA_DIR` and otherwise refuses — it never falls back to the default directory. A relative `AR_DATA_DIR` is refused by both: the API reads it from wherever it was started, which the command cannot know.
- **Backup** copies the data directory and the key files into a new directory (mode 0700, key files 0600) with a manifest of every file's size and SHA-256.
- **Restore** verifies the whole backup against its manifest before it touches anything, and accepts no symbolic link inside a backup. It only ever replaces a data directory (one with a `PG_VERSION` file), an empty directory, or nothing — `--force` does not change that, and a data directory that is a symbolic link is refused.
  - `--force` replaces the data directory and key files that are there with the backup's state: everything written since the backup is lost.
  - `--drop-keys` is needed as well when a key file exists now that the backup does not have: restoring the backup's state removes it. The command prints which key files it restored and which it removed.
  - If a step of the swap fails, the old directory and keys are put back. If putting them back fails too, they are kept in `<data directory>.replaced-…` beside the data directory, and the error names that directory and what to move where.
- Both refuse while a process holds the data directory, and neither prints anything of a key (names, counts and sizes only). Refusals, failures and warnings go to the error stream. Exit codes: 0 done, 1 refused or failed, 2 usage.
- **After a crash of the API** its lock is left behind. Both commands treat a lock whose process no longer runs as free, as the API does, and print a warning: the backup is then a copy of a directory that was not shut down cleanly, which PostgreSQL recovers when it is next opened.
- **Before an upgrade:** back up, then start the new version (it applies its migrations at start). To go back, stop it and restore: migrations only go forward, so the backup is the way back.
- **If a restore is killed half-way** it leaves `<data directory>.replaced-…` (what was there before) or `<data directory>.restoring-…` (a copy of the backup) behind. The next restore refuses while either exists and deletes neither: look at them, move the old data back or away, then run the restore again.
- **Limits (honest):** the manifest detects a damaged or incomplete backup, not a forged one (it is not signed). A cold copy on the same machine — no schedule, no encryption, no off-site copy, no point-in-time recovery. A backup holds private keys in clear: keep it where the data directory itself may be kept, and outside the repository. The lock is a file beside the directory's name: an API started on another name of the same directory (a link the command was not given) is not seen. A restored directory is opened by whatever version starts on it next, which migrates it forward again; an older version refuses to start on a newer schema (slice 64). `AR_ACCEPT_NEWER_DATABASE` starts it all the same, for an emergency: [OPERATION.md](OPERATION.md) §3.1 says what then does not work. The same refusal meets a developer who changes to a branch with other migrations: give each branch a data directory of its own (`AR_DATA_DIR`).

## SDK packages

`npm run sdk:pack` builds the four packages — `@antireverse/protocol`, `shield-node`, `guard` and `harden` — as plain JavaScript with type declarations and writes them to `dist/sdk` (gitignored):

```bash
npm run sdk:pack                                   # build, check the dependency allowlist, pack, bill of materials, signed manifest
npm run sdk:verify -- dist/sdk                     # every file against the manifest, and the signature
npm run sdk:verify -- <dir> --expect <fingerprint> # on another machine: the fingerprint the builder gave you
```

- **`sdk:pack` publishes nothing and its tarballs cannot be published** (the packages on npm were built by `sdk:release`, below). The version is the packages' own and the packed manifests keep `"private": true`, so `npm publish` refuses them. The publishable tarballs are built by a separate command into a separate folder: see "Publishing (owner only)" below.
- **What is in `dist/sdk`:** four tarballs, a CycloneDX 1.5 bill of materials for each (`*.cdx.json`, the runtime dependencies as `package-lock.json` pins them) and `sdk-manifest.json`: every file with its size and SHA-256, the commit and the tool versions.
- **Dependencies.** Shield and Guard have none. The protocol needs zod. Harden needs Babel and zod and carries its own copy of the compiled protocol, so no tarball depends on another `@antireverse` package and installing one never asks a registry for that name. `tools/sdk/allowlist.json` lists every runtime dependency by name and exact version with the integrity `package-lock.json` has for it; the pack fails on anything else, on other bytes under a listed version, on a package that does not come from the npm registry, on an install script, and on any dependency of Shield or Guard. `npm run sdk:allowlist` prints today's list for review.
- **Reproducible.** Two clean builds on one machine give byte-identical tarballs. Another Node, npm or TypeScript version may not; the manifest records the versions used.
- **The signature (read this).** The manifest is signed with the release gate's local Ed25519 key (`AR_GATE_KEY_FILE`, default `~/.config/airverse/gate-key.json`, outside the repository). `npm run sdk:pack` creates that key file on first use, like the release gate does, and prints where; it is a secret — keep it private and out of any repository. `sdk:verify` never creates a key. It fails on a changed, missing or extra file, a changed manifest, and an untrusted signer: with `--expect <fingerprint>` only that fingerprint is trusted, without it only your local key. A valid result shows that the files are the ones the holder of that key signed. It is **not provenance**: nothing proves which source or which machine built them, and nobody else approved them.
- **Workspace development is unchanged.** The source `package.json` files still point at the TypeScript source; the packed shape is made in a staging folder at pack time. `npm run sdk:build` alone compiles into `packages/<name>/dist`.
- **What the commands remove.** Only their own build folders, each printed before it is emptied, and only when the folder is empty or carries the marker file they wrote: `sdk:build` the four `packages/{protocol,shield-node,guard,harden}/dist`; `sdk:allowlist` those four and `dist/sdk-work` (it has to build to see what is imported); `sdk:pack` those five and `dist/sdk`; `sdk:release` those five and `dist/sdk-release`; `sdk:verify`, `sdk:release-check` and `sdk:published-check` nothing in the repository.
- **Limits (honest):** this pack is local: no provenance attestation and no second approver. Harden's tarball still gets Babel and zod from your npm registry when you install it. The [compatibility workflow](.github/workflows/compatibility.yml) installs and uses the tarballs on Linux and Windows with each Node line. Harden's packed manifest declares Babel's Node range (see Quickstart, "Node for Harden"). The packed READMEs are the guides with their commands rewritten for the installed package; `docs/getting-started.md` and `docs/reverse-assessment.md` are in the repository only.

### Publishing (owner only)

Shield, Guard and Harden are published together, with one version (`@antireverse/protocol` never is: Harden carries its own copy). 0.1.0 was published by hand on 2026-11-28, every version since from CI. A release from CI:

1. **Before.** The packages have a version of their own as soon as their code differs from the published one, and `CHANGELOG.md` has a section for it: tests ask for both. What CI does can be tried in a clean clone with the commands below.
2. **Build.** On GitHub, Actions → *Release SDK* → *Run workflow*, on `main`. The first job builds the three tarballs and asks npm that the version is not there yet. It publishes nothing.
3. **Approve.** The second job waits for the owner (the environment `npm-release`). Once approved it publishes exactly those tarballs with provenance, and compares what npm then holds. This cannot be taken back: a published version is used up for good.
4. **Record.** Actions → *Release record*, with the number of that run and the version, prints the files of `releases/<version>/`. Commit them, then run `npx vitest run --project sdk tools/sdk/test/release.test.ts`: it lists every line of the README, the guides, the Console and the skill that must move to the new version. Where `CHANGELOG.md` marks an entry of Shield with **Security**, the version also goes into `SHIELD_SECURITY_RELEASES` of the Console with a sentence on what the hole was, so that Apps on an older Shield are told: `npx vitest run --project console apps/console/test/shield-version.test.tsx` fails until it does.

By hand, and to try a release out, these prepare and check. None of them publishes:

```bash
npm run sdk:release                                  # the three publishable tarballs → dist/sdk-release
npm run sdk:release-check -- dist/sdk-release        # before: verifies the folder, asks the registry (read-only), prints the commands
npm run sdk:published-check -- dist/sdk-release      # after: the registry has the same bytes
npm run sdk:record-check -- releases/0.3.0           # anyone, any time: the committed record of a release
```

1. **`sdk:release`** refuses a working tree with uncommitted changes and a `HEAD` that is not `origin/main` as this clone last fetched it (it fetches nothing: run `git fetch origin` yourself first); a file that git ignores inside a package's source folder, or a tracked file marked skip-worktree or assume-unchanged (neither shows in `git status`); and an `origin` that holds credentials or is not this project's repository. Only files compiled or copied from sources that the release commit tracks go into a tarball. It writes three tarballs without `"private"`, with `publishConfig.access: "public"` and the repository's public metadata, a bill of materials for each and a signed `sdk-manifest.json` naming the commit. The README inside each tarball is its npm page: it says that this is an early release, that there is no hosted Airverse service, that the release gate is blocked and that scores come from a stand-in. Each tarball also carries the part of `CHANGELOG.md` about its package; without a section for the version nothing is built.
2. **`sdk:release-check`** verifies the folder as `sdk:verify` does, prints each tarball's name, version, size, SHA-256 and npm `integrity`, asks the public registry — read-only — that none of the three versions exists yet, and prints the commands to run, one per line: `npm login`, then one `npm publish <tarball> --access public` per package, then a note about staging (step 4). It runs none of them. Offline, it says so and prints no commands.
3. **Publishing by hand** is done by the owner, with their own npm login and one-time code. A published version can never be used again, even after an unpublish, and npm restricts unpublishing: look at the list before the first `npm publish`.
4. **Approving a staged publish.** As observed on 2026-11-28, npm *staged* the first publish of each package instead of releasing it ([staged publishing](https://docs.npmjs.com/staged-publishing/)): the package appeared with a placeholder version `0.0.0-stage`, and the real version stayed hidden until the owner approved it on npmjs.com under "Staged Packages". Until then `npm view <name>@<version>` answers 404, and a second `npm publish` of the same tarball answers `409 Conflict … Cannot publish over previously staged version`, which is harmless. `0.0.0-stage` stays listed beside the real version afterwards.
5. **`sdk:published-check`** compares the registry's `dist.integrity` of each `name@version` with the local tarball and fails on a difference or a missing package. When the name is on the registry but the version is not listed, it says that the publish may be staged and waits for step 4. With `--wait <seconds>` (1 to 3600) it asks again every 15 seconds while a version is not listed or the registry does not answer, and a last time when the seconds are over, because npm lists a version some minutes after `npm publish` has answered; other bytes than the local ones fail at once. While it waits it says on the error stream what it waits for; what it prints at the end is what one question prints. Stopped during a wait (Ctrl-C), it takes its temporary folder with it. The release workflow waits ten minutes.
6. **The record.** After the check passes, the signed `sdk-manifest.json` and the three bills of materials of the release folder are committed under `releases/<version>/` (never the tarballs), with `integrity.json`: the npm `integrity` (sha512) of each tarball. `integrity.json` is derived when the record is written and is **not signed**; the signed manifest holds the SHA-256 of each tarball.

#### Checking a published package

Anyone can compare what the registry serves with the record, without trusting this README:

```bash
npm view @antireverse/shield-node@0.3.0 dist.integrity     # what the registry holds; compare with releases/0.3.0/integrity.json
npm run sdk:record-check -- releases/0.3.0                 # in a clone: the record's signature and files, offline
npm run sdk:record-check -- releases/0.3.0 --online        # the same, then asks the registry (read-only) and compares
```

`sdk:record-check` writes nothing in the repository, prints the fingerprint of the key that signed the record, and accepts `--expect <fingerprint>`. It shows that the record was signed by that key and, online, that the registry holds the bytes the record lists. It does not show who holds the key or what source built the bytes.

- The unscoped name `antireverse` on npm is held by this project since 2026-11-28, as a placeholder with no code and no command (its source is `releases/placeholder-antireverse/`). Every command here and in the guides still says `npx --no-install antireverse`: without `--no-install`, npx would download and run whatever is published under that name when Harden is not installed, and a placeholder that runs nothing is still not Harden.
- **Limits (honest):** the signature of a record is that of the key of its build, not provenance; 0.1.0 has no provenance at all, and from 0.2.0 on npm shows an attestation (`npm audit signatures`). One person approves a release. Nothing checks the published packages again on a schedule. The text of an npm page is fixed inside its version and names its build commit; it changes only with a new version. The maintainer's npm name and email are public on the registry, as for every npm package.

## Commands

| Command | Does |
|---|---|
| `npm run verify` | Lint and format check, type-check, all unit and integration tests, the HTTP journey |
| `npm test` | Tests only |
| `npm run e2e` | The browser journeys (Playwright), which also check every page of the Console for accessibility. One-time set-up: `npx playwright install --only-shell --no-remove chromium` (about 100 MB) |
| `npx vitest run --project fuzz --project fuzz-timing` | Hostile input made up by the thousand, against Shield and the API. `FUZZ_SEED` and `FUZZ_SECONDS` try other input, for longer (`tests/e2e/fuzz/run.ts`) |
| `npm run bench` | Shield overhead benchmark; fails when p99 exceeds 0.5 ms per request |
| `npm run dev` | API and Console |
| `npm run dev:range` | The reference target (needs `AR_SHIELD_KEY`) |
| `npm run fix` | Apply formatting and safe lint fixes |
| `npm run detection-replay` | Measures recall and false positives of every rule pack and compares them with the baseline (see [Release gate](#release-gate)) |
| `npm run gate:release` | The release gate: every check that can run, and a signed report (see [Release gate](#release-gate)) |
| `npm run gate:verify-report -- <dir>` | Checks a gate report's signature |
| `npm run sdk:pack` | Builds and packs the four SDK packages into `dist/sdk` with bills of materials and a signed manifest (see [SDK packages](#sdk-packages)); publishes nothing |
| `npm run sdk:verify -- <dir> [--expect <fingerprint>]` | Checks a packed folder against its manifest and the manifest's signature |
| `npm run sdk:build` | Compiles the packages into `packages/<name>/dist` only |
| `npm run sdk:release` | Owner: builds the three publishable tarballs into `dist/sdk-release` from a clean tree on `origin/main`; publishes nothing (see [Publishing](#publishing-owner-only)) |
| `npm run sdk:release-check -- <dir>` | Owner, before publishing: verifies the folder, asks the registry read-only, prints the commands to run |
| `npm run sdk:published-check -- <dir>` | Owner, after publishing: the registry's integrity of each package against the local tarball |
| `npm run sdk:record-check -- <dir> [--online] [--expect <fingerprint>]` | Checks a committed release record (`releases/<version>/`): signature and files; with `--online`, also against the registry, read-only |
| `npm run sdk:allowlist` | Prints today's runtime dependency closure in the form of `tools/sdk/allowlist.json` |
| `npm run data:backup -- --to <dir>` | Copies the data directory and its key files to a new directory (API stopped; see [Backup and restore](#backup-and-restore)) |
| `npm run data:restore -- --from <dir> --data-dir <dir> [--force] [--drop-keys]` | Verifies a backup and puts it in place; `--force` replaces the data directory that is there |
| `npm run data:backup-server -- --to <dir> --key-dir <dir>` | The same for a PostgreSQL server (`AR_DATABASE_URL`), while the API runs; `--into <dir> [--keep <days>]` for every night ([OPERATION.md](OPERATION.md) §10) |
| `npm run data:restore-server -- --from <dir> --key-dir <dir> [--force]` | Verifies such a backup and puts it in place as one transaction (API stopped) |

## Configuration

| Variable | Used by | Default |
|---|---|---|
| `HOST`, `PORT` | API, reference target | `127.0.0.1`; `8787` (API), `4010` (reference target) |
| `PORT` | Console | `3000` |
| `AR_DATA_DIR` | API | `apps/api/.data/pg` |
| `AR_ACCEPT_NEWER_DATABASE` | API, `vulns:sync` | none. An API refuses to start on a database that holds a migration it does not have. The name of the newest such migration starts it all the same, for that one only. See OPERATION.md §3.1 |
| `AR_API_URL` | Console, reference target | `http://127.0.0.1:8787`. The Console's own way to the API |
| `AR_PUBLIC_API_URL` | Console | `AR_API_URL`. The API's address as customers reach it (`https://api.example.org`), for the set-up code that they copy. The Compose file of `deploy/` requires it. A value that is no `http` or `https` address, or that names the host of `AR_API_URL` by a name without a dot, stops the start |
| `AR_TRUSTED_PROXIES` | API and Console, the same on both | none (the Compose file of `deploy/` sets `attached`). The machines whose word about a visitor's address is believed (`X-Forwarded-For`): addresses, networks such as `192.0.2.0/24`, or `attached` for loopback and the private networks this machine is directly attached to, which is enough for one proxy. `none`: nobody. A value that cannot be read stops the start. See OPERATION.md §12 |
| `AR_SHIELD_KEY` | reference target | none — without it Shield is disabled and the server still runs |
| `AR_POLICY_PUBLIC_KEY` | reference target | none — without it Shield observes only and never blocks |
| `AR_SHIELD_DISABLED=1` | any server using Shield | switches Shield off |
| `AR_ALLOW_PRIVATE_ALERT_URLS=1` | API | off — alert channels must be public `https` |
| `AR_ACTOR_KEY` | any server using Shield | none — without it no Actor identities are sent and only network blocks are possible |
| `AR_CONSOLE_URL` | API (links in alerts) | `http://127.0.0.1:3000` |
| `AR_SMTP_*` | API (email alerts and sign-in codes) | none — email alerts are off and sign-in answers 503 `sign-in-unavailable` unless `AR_AUTH_DEV_CODES=1`; see [Detection and alerts](#detection-and-alerts) |
| `AR_AUTH_DEV_CODES=1` | API (sign-in) | off. Prints each sign-in code on the API's standard error instead of mailing it, for local development. The API refuses to start with it when `NODE_ENV=production` |
| `AR_PUBLIC_ORGANIZATIONS=1` | API | off. Opens the unauthenticated `POST /v1/organizations` (403 `signup-closed` otherwise), which returns an admin key to anyone who can reach the API: for scripts, the release gate and tests. People make Organizations signed in (`POST /v1/me/organizations`). The API logs a warning at start when it is open |
| `AR_WEBAUTHN_RP_ID`, `AR_WEBAUTHN_ORIGIN` | API | unset. Turn on passkeys (slice 24b): the domain credentials are bound to (for example `console.example.com`) and the exact origin of the Console (for example `https://console.example.com`); `AR_WEBAUTHN_RP_NAME` sets the name the browser shows (default `Airverse`). Without both, the passkey routes answer 503 `passkeys-unavailable` and a step-up is by email code only. A browser accepts a domain, not an IP address: use `localhost` for local work. |
| `AR_REQUIRE_PASSKEYS` | API | unset (off). `1` requires a passkey of every Owner and Admin (slice 24e): they confirm sensitive acts with a passkey, not an email code. Until an Owner or Admin has a passkey, a code step-up works only to add the first one. Needs `AR_WEBAUTHN_RP_ID` and `AR_WEBAUTHN_ORIGIN` (without them the flag is ignored, with a warning). If someone loses their device, turn it off, let them add a new passkey, turn it on. |
| `AR_AUTH_CODES_PER_DAY` | API (sign-in) | `1000`. Sign-in codes sent in a rolling day across every address; each address is also limited to 5 an hour |
| `AR_AUTH_CODES_PER_ADDRESS_PER_DAY` | API (sign-in) | `10`. Sign-in codes sent to one address in a rolling day |
| `AR_AUTH_CODES_PER_CLIENT_PER_DAY` | API (sign-in) | `30`. Sign-in codes asked for from one client network (IPv4 /24, IPv6 /48) in a rolling day, whatever the address, so that one network cannot spend the service's daily cap. Behind the Console, the network is the visitor's: the Console forwards it in `X-Airverse-Client-Address`, which the API accepts from a peer on loopback or one of `AR_TRUSTED_PROXIES`, when the request did not come through a proxy |
| `AR_OPS_TOKEN` | API (operator routes, `/ops`) | none — operator routes answer 404 |
| `AR_VITALS_TOKEN` | API and Console, the same 32–512 printable characters on both | none — SLO-08 stays "not measured" and the Console sends no page-load reports |
| `AR_OPS_WEBHOOK_URL`, `AR_OPS_WEBHOOK_SECRET` | API (SLO burn alerts) | none — alerts are logged only |
| `AR_PROVE_CAMPAIGNS=1` | API | off — Campaigns cannot be created |
| `AR_PROVE_ENGINE` | API | `scanner`. `stand-in` selects the scripted engine of six fixed checks. `model` selects the model-driven engine, which **cannot be turned on in this version**: the API starts, `GET /v1/ops/prove` says why it is off, and no Campaign can be created. Any other value stops the start |
| `AR_PROVE_MODEL` | API | none. The model id. It needs an entry in `apps/api/config/model-prices.json` that is at most 90 days old: a price is read from that table or there is none |
| `AR_PROVE_SPEND_CAMPAIGN_USD_MAX`, `AR_PROVE_SPEND_MONTH_USD_MAX`, `AR_PROVE_SPEND_LIFETIME_USD_MAX` | API | `0` each: nothing is spent. The operator's hard caps on model spending, in dollars (`3`, `3.00`): for one Campaign, for one calendar month (UTC) and for the whole life of the deployment (it never resets), across all Organizations. Each must be above 0, and Campaign ≤ month ≤ lifetime. Recommended for a limit of 50 USD: `3`, `45`, `50`. A value that is not an amount stops the start |
| `AR_PROVE_MODEL_KEY` | API | none. Read once at start and deleted from the API's environment. It stays visible in the environment of whatever started the API, so start the API directly (see [Pentest Campaigns](#pentest-campaigns)). Never export it for the evaluation command, which asks for the key itself and refuses to run while this variable is set |
| `AR_PROBES=1` | API (synthetic probes) | off — SLO-06 is not measured; any value but unset, empty, `0` or `1` stops the start |
| `AR_GATE_KEY_FILE` | release gate | `~/.config/airverse/gate-key.json` |
| `AR_NEXT_DIST_DIR` | Console | `.next` — the browser e2e sets `.next/e2e` so it can run beside a dev server |

## Repository layout

| Path | What it is |
|---|---|
| `packages/protocol` | The wire contract: Event schema, key and identifier formats, API bodies |
| `packages/shield-node` | Shield for Node: Express and plain `http` middleware with no runtime dependencies |
| `packages/guard` | Guard: the browser library, plain ES modules with no dependency |
| `packages/harden` | Harden: the transform engine, the leak scan and the `antireverse` command |
| `packages/prove` | Prove: the Reverse Assessment, its sandbox and the Campaign engine interface |
| `apps/api` | The API: authentication, Organizations and Apps, ingest, Policies, detection, alerts, Prove, audit, usage and SLOs |
| `apps/console` | The Console (Next.js) |
| `apps/range` | `ar-range`, the reference target that Shield observes |
| `tools/gate` | The release-gate runner |
| `tools/sdk` | The SDK build, pack and verify tooling, with the dependency allowlist |
| `tests/e2e` | The journeys over HTTP and in a real browser |
| `docs/` | The developer guides |
| `skills/` | The Claude skill that sets Airverse up in a project |
| `releases/` | The record of each npm release: signed manifest, bills of materials, integrity list (no tarballs) |
| `brand/` | The Airverse mark |
| `*.md` at the root | The specification: PRD, SDD, SECURITY, PERFORMANCE, OPERATION, QASUITE, UIUX, MEMORY |
| `tickets/`, `plans/` | The ticket and implementation plan of each slice, with spike findings |

## What is deliberately missing

Airverse is a pre-release that you run yourself.

- **Accounts have limits.** People sign in with a six-digit code mailed to their address (or printed with `AR_AUTH_DEV_CODES=1`) or with a passkey; the Console keeps an opaque session token in an httpOnly cookie (12 hours idle, 7 days at most, revoked on sign-out). There is no single sign-on, no second approver for a sensitive act, and no sign-in with an admin key: that is for machines. Without `AR_PUBLIC_ORGANIZATIONS=1` only a person who is signed in can make an Organization. An Organization made before accounts is claimed once, in the Console, with its admin key.
- **One API process.** The keys that sign Attestation Tokens are a file of that process. Without `AR_DATABASE_URL` the API uses PostgreSQL embedded in that process (PGlite), which is for development: exactly one process may open the data directory, and it is not durable against power loss. With it, the API uses a PostgreSQL 16 server ([OPERATION.md](OPERATION.md) §3.1). Both have row-level security.
- **Policies are simple.** Rules match a path pattern and methods, and block, throttle, or require a signed request. No conditions, rollout or push channel yet; simulation is an estimate from recorded traffic (see [Policy simulation](#policy-simulation)). Shield polls for the signed Policy every 5 seconds.
- **Signing key.** The API signs Policies with an Ed25519 key in `signing-key.json` beside the data directory. Back it up with the database (`npm run data:backup` copies both, see [Backup and restore](#backup-and-restore)): losing it means re-configuring every Shield's `AR_POLICY_PUBLIC_KEY`.
- **Broad Rules.** Enforcing a Rule whose pattern starts with a wildcard needs a stronger confirmation; `/**` cannot be enforced.
- **Matching is deliberately wide.** Shield also matches decoded and dot-resolved forms of the path, so a request whose path *resolves* into a blocked area is blocked too. A Rule limited to GET also holds for HEAD.
- **No rotation of Shield keys, no event sampling, no hosted service.** Admin keys can be made and revoked; a Shield key lives as long as its App. Rate limits exist, but their counters are per Shield instance (see [Rate limits and login protection](#rate-limits-and-login-protection)). The CI gates are Harden's exit codes (`--fail-on`, `--min-rrs`, `antireverse gate`); there is no hosted CI integration.
- **Route templates have limits.** Shield records the route template, never the concrete URL. Install it on the application rather than on a mounted router where you can: the path above Shield is recorded as `(mount)`. A regular-expression mount is recorded as `(unmatched)`; one without capture groups that matches non-numeric text is not detectable and is unsupported.

The order in which these arrive is in [PRD.md](PRD.md) §18.

## Development

```bash
npm install
npm run verify   # lint and format check, type-check, unit and integration tests, the HTTP journey
npm run e2e      # the browser journey; see Commands for the one-time Playwright set-up
```

How work is done here (the full rules are in [CLAUDE.md](CLAUDE.md) and [OPERATION.md](OPERATION.md) §4):

- **Design before code.** A design is approved first; then a ticket in `tickets/` and a plan in `plans/`.
- **Test first.** A failing test, seen failing, then the code.
- **Evidence before claims.** Run the command and read its output before saying something passes.
- **Independent review.** Every slice is reviewed by someone who did not write it, and the review must reproduce what it reports.
- **English** for code, documents and interface text.

Run the tests without `AR_ACTOR_KEY` set in the shell: Shield's pinned tests expect actor hashing to be off.

**Tests with a time budget run last.** `npm test` runs every project at once. The test files listed in `vitest.timing.ts` — those whose time bound measures CPU work, a ratio of two timings or the start of a process, such as Guard's 25 ms budget — run after all the others, one file at a time, in projects named `<project>-timing`. To run one package's tests, name both: `npx vitest run --project guard --project guard-timing`. A new test of that kind goes into a file on that list; a test in `tools/gate/test/timing.test.ts` keeps the configuration, the compiled-output run and the release gate's file lists on it. The budgets are measured on a developer's machine: they catch a regression, they are not a measurement on a phone.

To report a bug or propose a change, open an issue first; [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) how we work together. For anything that could be a vulnerability, see [Security](#security).

## Security

**Reporting a vulnerability.** Do not open a public issue. Use GitHub's private vulnerability reporting: on this repository's **Security** tab, choose **Report a vulnerability**. The reporting policy is in [.github/SECURITY.md](.github/SECURITY.md).

**Threat model.** [SECURITY.md](SECURITY.md) at the root is the product's security specification: the threats Airverse defends customers against, the threats to the platform itself, and the controls against misuse of its offensive capability.

**Authorised use only.** Prove attacks only Builds whose manifest the Organization registered and hosts whose ownership it has proven, under Rules of Engagement it signed. Do not point any part of this repository at systems you do not own.

## License

Airverse is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for the copyright notice.
