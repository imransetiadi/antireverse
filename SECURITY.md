---
title: "Airverse — Security"
aliases: [SECURITY]
project: anti-reverse
doc: SECURITY
version: 0.1.0
status: approved
updated: 2026-11-10
language: en
tags:
  - anti-reverse
  - spec/security
related:
  - "[[PRD]]"
  - "[[SDD]]"
  - "[[PERFORMANCE]]"
  - "[[OPERATION]]"
  - "[[QASUITE]]"
  - "[[UIUX]]"
  - "[[MEMORY]]"
---

# Airverse — Security

Airverse is a security product, an attractive target, and a holder of offensive capability. This document covers all three: the threats it defends customers against (§4), the threats to the platform itself (§5), and the misuse of the platform as a weapon (§6). Architecture is in [SDD.md](SDD.md); verification of every control is in [QASUITE.md](QASUITE.md); response procedures are in [OPERATION.md](OPERATION.md).

---

## 1. Security objectives

| # | Objective |
|---|---|
| O1 | Raise an attacker's cost to understand, modify, clone or abuse a protected product, and make every attempt observable. |
| O2 | Never make a customer less safe: no new leak, no new outage path, no new privileged third-party code in their product without integrity guarantees. |
| O3 | Keep tenants isolated from each other in every store, cache, queue and sandbox. |
| O4 | Make offensive capability unusable outside ownership-verified scope. |
| O5 | Collect the minimum data a decision needs and keep it only as long as it is useful. |
| O6 | Be auditable: every security-relevant action has an actor, a time and a reason. |

## 2. Stated limits

Customers must be able to rely on what follows being true.

- **Client code can always be read eventually.** Harden raises cost and breaks tooling reuse; it does not create secrecy. Secrets that must stay secret belong on the server.
- **Guard can be bypassed by a sufficiently skilled attacker.** That is why Guard only reports and Shield decides, and why Radar looks for the bypass itself.
- **An attacker can drive a genuine client.** Request signing stops scripts, not humans or full-browser automation; behaviour rules and rate limits cover that gap.
- **RRS is empirical and relative.** It measures resistance against a stated agent, model and budget. It is not a certification.
- **Airverse is not a volumetric DDoS service, a WAF replacement, an EDR, or a substitute for secure server-side design.**
- **Protection through obscurity alone is a recognised weakness.** Every obscurity measure here is paired with detection or server-side enforcement.

## 3. Assets and trust boundaries

Trust zones Z0–Z8 are defined in SDD §3. Assets ranked by impact if compromised:

| Rank | Asset | Why it matters |
|---|---|---|
| 1 | SDK release pipeline and signing keys | A malicious Guard or Shield release reaches every customer |
| 2 | Policy and attestation signing keys | Forged bundles disable protection; forged tokens impersonate trusted clients |
| 3 | Prove sandboxes and their egress | Offensive tooling pointed at the wrong target, or used as a pivot |
| 4 | Tenant data: events, Findings, evidence, policies | Reveals each customer's weaknesses and traffic |
| 5 | Console identities and API keys | Policy tampering, protection shutdown |
| 6 | Control plane availability | Loss of visibility and updates (enforcement continues locally) |

## 4. Threat model A — attacks on customer products

What Airverse defends against, which module answers, and how the answer is measured.

| ID | Threat | Typical technique | Modules | Reference taxonomy | Measured by |
|---|---|---|---|---|---|
| TA-01 | Static reverse engineering of shipped code | Bundle analysis, decompilation, string extraction, source-map recovery | Harden, Prove | MASVS-RESILIENCE-3; CWE-540 | RRS OBJ-W1, OBJ-W3 |
| TA-02 | Dynamic analysis | Debugger, instrumentation and hooking frameworks, emulators | Guard, Radar | MASVS-RESILIENCE-4 | Signal recall suite |
| TA-03 | Tampering and repackaging | Patching checks out, removing paywalls, injecting code | Harden, Guard, Shield | MASVS-RESILIENCE-2; CWE-353 | RRS OBJ-W4 |
| TA-04 | Cloning and phishing mirrors | Copying the frontend to another origin | Harden (origin lock), Radar (Clone Beacon) | ATT&CK T1566 | Clone Beacon test |
| TA-05 | Secret extraction | Harvesting keys, tokens and internal URLs from builds | Harden (leak scan, Canaries) | CWE-798 | RRS OBJ-W2; Canary time-to-detect |
| TA-06 | Scripted API abuse and replay | Replaying captured requests outside the app | Guard (signing), Shield, Radar (`replayed-request`: copies within 60 seconds at one Shield; later ones are refused as stale where a Rule requires a signature) | CWE-294; API2:2023 | RRS OBJ-W5; replay suite recall |
| TA-07 | Credential stuffing and account takeover | High-volume login attempts with breached pairs | Shield, Radar | OAT-008; ATT&CK T1110.004; CWE-307 | Replay suite recall |
| TA-08 | Scraping and data harvesting | Systematic traversal of pages or endpoints | Shield (`throttle`, `deceive`), Radar (`scraping`: one client that reads far more than others; not a scraper spread over many addresses) | OAT-011 | Replay suite recall |
| TA-09 | Enumeration and object-level probing | Walking identifiers to reach other users' objects | Shield, Radar | API1:2023; CWE-639 | Replay suite recall |
| TA-10 | Automated business-logic abuse | Fake accounts, coupon and gift-card guessing, inventory hoarding | Shield, Radar (`fake-accounts`: many accounts from one network, or from many that ask for nothing else; not a script that behaves like a visitor. Coupons and stock: a Rule of your own) | OAT-019, OAT-002, OAT-021; API6:2023 | Replay suite recall (accounts); custom-rule tests |
| TA-11 | Exploitation of common web weaknesses | Injection, SSRF, path traversal | Shield heuristics, Prove (Pentest) | API7:2023; ATT&CK T1190 | Pentest Findings |
| TA-12 | Undocumented and forgotten endpoints | Calls to routes outside the contract | Shield (positive API model) | API9:2023 | Unknown-route tests |
| TA-13 | Application-layer resource exhaustion | Expensive endpoints called at volume | Shield rate limits | API4:2023; OAT-015 | Load tests |
| TA-14 | AI-agent-assisted reconnaissance and reverse engineering | Agents driving the techniques above at machine speed | All; Prove uses the same class of agent | — | RRS trend per Build |
| TA-15 | Licence bypass and piracy (Phase 3) | Key sharing, patched licence checks | Harden, Guard, Shield | MASVS-RESILIENCE-2 | Phase 3 suite |

Taxonomy keys: OWASP MASVS, OWASP API Security Top 10 (2023), OWASP Automated Threats (OAT), MITRE ATT&CK, CWE.

## 5. Threat model B — attacks on the Airverse platform

STRIDE letters: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege. Control identifiers refer to §7.

| ID | Threat | STRIDE | Impact | Controls |
|---|---|---|---|---|
| TP-01 | Cross-tenant data access through a query, cache or object-path flaw | I, E | Critical | SC-ISO-01…04, SC-SDL-05 |
| TP-02 | Theft or misuse of signing keys | S, T | Critical | SC-KEY-02, SC-KEY-03, SC-IAM-06, SC-LOG-02 |
| TP-03 | Malicious or compromised SDK release | T, E | Critical | SC-SUP-01…05 |
| TP-04 | Forged or replayed Attestation Token; Guard emulation | S | High | SC-KEY-01, short TTL, key binding, challenge programs, SC-TEL-02 |
| TP-05 | Event forgery or poisoning to frame a victim or hide an attack | T, R | High | SC-TEL-01…03 |
| TP-06 | Policy tampering through a compromised Console account | T, E | High | SC-IAM-01, SC-IAM-03, SC-LOG-01, rollout guardrails |
| TP-07 | Sandbox escape or pivot from Prove | E, I | Critical | SC-ISO-05, SC-INF-04, SC-SUP-06 |
| TP-08 | Prompt injection of Adversary Agents by artifact or target content | T, E | High | SC-AI-01, SC-AI-02 |
| TP-09 | Use of Prove against a third party | S | Critical | SC-USE-01…08 |
| TP-10 | Over-collection or leakage of personal data in telemetry | I | High | §8, SC-LOG-03, SC-AI-03 |
| TP-11 | Denial of service against Ingest, Attestation or the control plane | D | Medium (enforcement continues locally) | SC-INF-02, fail-open design, quotas |
| TP-12 | Insider misuse of production access | I, T | High | SC-IAM-06, SC-LOG-01 |
| TP-13 | Abuse of kill switches or safe mode to disable protection | T, D | High | SC-IAM-03 (step-up and dual approval), SC-LOG-02 |
| TP-14 | Tenant data exposed to model providers beyond intent | I | Medium | SC-AI-03 |
| TP-15 | Vulnerable dependency or base image | T, E | Medium | SC-SUP-03, SC-SDL-03, SC-INF-03 |
| TP-16 | Console account takeover | S | High | SC-IAM-01, SC-IAM-05 |
| TP-17 | Webhook forgery, or server-side request forgery through customer-supplied URLs | S, T | Medium | Signed webhooks, destination validation, egress proxy |
| TP-18 | Compromise of the content delivery path for bundles, key sets or Guard assets | T | High | SC-KEY-03, SC-SUP-04 |

## 6. Threat model C — misuse of Airverse

Prove contains a reverse-engineering toolbelt and an autonomous pentest engine. Both are dual-use. The design assumes someone will try to rent them.

| Misuse | Why it is blocked |
|---|---|
| Upload a competitor's app and ask for it to be reverse engineered | Reverse Assessments accept only Builds whose manifest was signed by the tenant's own CI identity and whose artifact carries that tenant's planted markers (SC-USE-01) |
| Point a Pentest Campaign at someone else's site | Campaigns run only against Verified Targets; ownership is re-proven before each run; sandbox egress is an allowlist of exactly those hosts (SC-USE-02, SC-USE-03) |
| Use a verified domain to attack a shared platform behind it | Targets resolving to shared hosting or third-party SaaS go to manual review; provider testing policies are respected (SC-USE-05) |
| Create throwaway accounts to run attacks | Pentest Campaigns require a paid plan, a verified business identity and an account-age threshold (SC-USE-04) |
| Extract tooling or exploits from the platform | Evidence stays in tenant scope; no public sharing; sandboxes are destroyed after each run (SC-USE-07) |
| Use Guard to track end users across sites | Device identifiers are random, first-party and resettable; no cross-site fingerprint exists to misuse (§8) |
| Use blocking features to censor or discriminate | Acceptable Use Policy; geographic and network rules are audited like any other policy change |

## 7. Control catalog

### Identity and access

| ID | Control |
|---|---|
| SC-IAM-01 | Passkeys or MFA are mandatory for Owner and Admin roles; phishing-resistant methods are the default. |
| SC-IAM-02 | SAML/OIDC single sign-on and SCIM provisioning (Phase 2). |
| SC-IAM-03 | Least-privilege roles scoped to Apps. Sensitive actions — promoting a rule to enforce, starting a Campaign, rotating keys, using a kill switch, deleting data — require step-up authentication, are audited, and can require a second approver. |
| SC-IAM-04 | API keys are scoped, expiring, stored hashed and identifiable by prefix. CI authenticates with short-lived federated identity tokens. |
| SC-IAM-05 | Sessions are short-lived and rotated; unusual sign-in location or device triggers re-authentication. |
| SC-IAM-06 | Staff reach production only through just-in-time, time-boxed, approved and recorded sessions with hardware-backed authentication. No standing access to tenant data. Break-glass is documented and alarmed. |

> **As built (slice 28d, 2026-12-20).** The synthetic probes' own Organization is trimmed by the API, as the database owner and for that registered Organization only: its Policy versions beyond the newest 50 and its audit entries older than a day (but the newest of them) are deleted, at provisioning and every six hours. This is the one place audit entries are deleted; the chain of that Organization is a rolling window, which is acceptable because nobody signs in to it, it holds no tenant data and its keys live in memory only. Every tenant Organization's audit chain is untouched and still kept for the Organization's lifetime.

> **As built (slice 24a, 2026-12-10).** People sign in to the Console with a six-digit code mailed to their address: stored only as a hash, valid 10 minutes, 5 attempts, single use, at most 5 an address an hour and a service-wide daily cap; the start route answers the same for every address. A session is an opaque `ars_` token stored as SHA-256, ending after 12 hours unused or 7 days after sign-in, revoked on sign-out; the identity tables are reached only through narrow `SECURITY DEFINER` functions, and memberships sit under row-level security. A member acts in one Organization at a time (`X-Airverse-Organization`), audited as `user`; sign-ins write `user.sign_in` in each of the member's Organizations. SC-IAM-05 is met in part (short, revocable sessions; no rotation within a session and no location or device check). SC-IAM-01 and SC-IAM-03 are not met: one role (Owner), no passkeys, MFA or step-up (planned 24b and 24c). SC-IAM-04 is unchanged except that the admin key is now meant for machines: it still works on every admin route and does not expire.
>
> **As built (slice 24c1, 2026-12-18).** Three roles: Owner, Admin, Viewer. A Viewer reads and changes nothing on any admin route (one gate in `requireKey`, GET and HEAD only); only a signed-in Owner invites, revokes, changes roles and removes members (an admin key is refused), and an Organization always keeps an Owner. An invitation names an address and a role and lasts seven days; it is not mailed and carries no token: the invitee signs in with that address and answers it, and a definer function matches the invitation's address to the signed-in user's own. A removed member's access ends at the next request. Every change is audited by the user (`member.*`), with ids and roles, never addresses. The unauthenticated `POST /v1/organizations` is closed by default (slice 24c3; `AR_PUBLIC_ORGANIZATIONS=1` opens it, with a warning at start), so an Organization is made by a signed-in person unless the operator chose otherwise. SC-IAM-01 is met in part (roles exist; an Admin can still do what an admin key can, including deleting the Organization until 24c2).
>
> **As built (slice 24c2, 2026-12-18).** SC-IAM-04 is met in part for admin keys: a signed-in Owner makes one with a name and an optional expiry (at most 365 days), at most 20 are active at once, any admin principal lists them as prefix and last four characters (never the key), and an Owner revokes one. An expired key is refused as a revoked one, by the API's clock; a live stream closes at its next heartbeat. Making and revoking are audited (`key.create`, `key.revoke`) by the user, naming the key's id and name. Not met: Shield keys do not expire or take a name, a key made before this slice has no expiry, there is no rotation, scoping by role or App, or federated CI identity.
>
> **As built (slice 24b, 2026-12-18).** SC-IAM-03 is met in part: a signed-in member's most sensitive acts — making and revoking admin keys, inviting, revoking invitations, changing roles, removing members, requesting the Organization's deletion, and adding or removing a passkey — need a step-up in the last ten minutes of the session, by a passkey assertion or a fresh email code; without one the API answers 403 `step-up-required`. An admin key is a machine credential and is not asked. Passkeys are verified in-house on `node:crypto` (ES256 only, attestation `none`, origin and relying-party id from `AR_WEBAUTHN_*`, user presence, a one-time challenge good for five minutes, a signature counter that may not go back and is advanced atomically); only the public key is stored, behind definer functions like the other identity tables. Registering, removing and stepping up are audited by the user in each of their Organizations (`passkey.add`, `passkey.remove`, `session.step_up`). SC-IAM-01 is not met: passkeys are offered, not required for Owner and Admin, and sign-in is still the email code. Not covered by the gate yet: a second approver; passkeys other than ES256.
>
> **As built (slice 24b2, 2026-12-18).** The same gate now guards the rest of the sensitive acts of a signed-in member: throwing or lifting App safe mode, setting the Guard switch, starting a Campaign, enforcing a virtual patch, and publishing or rolling back a Policy when that promotes a Rule to Enforce (adding or editing Monitor Rules is not gated; nothing is stored when the step-up is missing). The check runs before the reason and the body are read, so a refusal reveals nothing. An admin key is still never asked. Operator routes are not a member's session and are unchanged.
>
> **As built (slice 24d, 2026-12-19).** SC-IAM-05 is met in part: a member lists their live sessions (times only, never a token), ends one or all the others, and the token of the session in use is replaced after every step-up (the old token stops working at once; the absolute seven-day limit and the twelve-hour idle limit are unchanged). Each change is audited by the user in each of their Organizations. Not done: re-authentication on an unusual location or device, and rotation without a step-up.
>
> **As built (slice 24b3, 2026-12-19).** The step-up gate also guards ignoring a Finding, a containment block, lifting one, and adding an allowlist entry (which exempts addresses from every Rule). Removing an allowlist entry only tightens and is not gated. An admin key is still never asked.
>
> **As built (slice 24e, 2026-12-19).** SC-IAM-01 is met when the operator sets `AR_REQUIRE_PASSKEYS=1`: an Owner or Admin then confirms every sensitive act with a passkey (the session remembers how it was stepped up), and an email code is accepted for them only while they have no passkey, to add the first. Off by default so that an upgrade locks nobody out. Sign-in itself is still by email code, so the first factor is not phishing-resistant yet; there is no grace period or per-Organization setting.
>
> **As built (slice 26g, 2026-12-20).** An Owner (with a step-up) can make an admin key for one App (`POST /v1/keys` with `app_id`). Such a key is held to the same gate as a Member with an admin grant on that App: it lists only that App, reaches `/v1/apps/<App>/…` and the App-keyed routes of slices 26c to 26f (incidents, findings, containments, allowlist, alert channels, targets, Campaigns) on rows tagged to that App, can tag new rows to that App only, and is refused (403) on keys, members, the audit log, the Rules of Engagement and everything else of the Organization. A key made without `app_id` is unchanged. Migration 0065 lets an admin key carry an App (never an Environment); revoking the key ends it as before, and the key list shows its App.

> **As built (slice 26j, 2026-12-22).** An administrative caller is let in before the request's body arrives, and decides how long that takes (Node's own limit is five minutes). Once the body is complete the whole decision is made again: session or key still valid, still a member, same role, grant still there. Access that ended meanwhile is refused (401 or 403) and nothing is written; a role that changed, upwards too, is refused and the request can be sent again. The same is asked after the two waits for the network that end in a write: creating an alert channel (its host name is resolved first) and verifying a target (DNS, then the file). For a Member, and an admin key made for one App, the grant on the row's own App is asked once more in the transaction that writes, on every route outside `/v1/apps/:appId`. What is left is the moment between the last check and the write, milliseconds, on every route. One exception: a test alert that is already on its way when the grant ends is still sent; it was audited, holds fixed text and goes to a channel the Member could test a moment before. A signed-in person's own routes (`/v1/me/...`) are checked once. A Member who adds a host that a target they cannot see already holds is refused with `target-unavailable` ("ask an Owner or Admin") and not told whose it is; that the host cannot be added is still visible to them, because hosts are unique in an Organization. Every change a person or a Campaign's run makes to an App's allowlist entries, alert channels, targets, Campaigns and App keys carries the App in its audit entry, so `GET /v1/audit?app_id=` shows them. It does not show: entries written before this release (the log is a hash chain and is not rewritten), a target whose verification lapsed at the daily re-check (that writes no entry), and access to the App gained by an invitation or lost with a role (those entries name the person). An admin key made for one App cannot claim an Organization that has no member (`POST /v1/me/organizations/claim`). The Campaign and operator routes now bound the request body (256 KiB) like the others.

> **As built (slice 26i, 2026-12-22).** A Member, and an admin key made for one App, can also read the name of their own Organization (`GET /v1/organization`: id, name, creation time), which the Console needs for every page, and, with a grant, the current Rules of Engagement: the window, intensity and exclusions their Campaign runs under, the targets of their own Apps only, no contact address, marked `partial: true` (its `content_sha256` is the hash of the whole signed version, as every Campaign and report carries it: a Member whose Apps own every target in the scope can use it to confirm a contact address they guessed, not to learn one). They also read the kill switches in force (`GET /v1/switches`): the global ones, and of the Apps' own those of the Apps granted to them, so that an App in safe mode does not look protected to the person who administers it (D-269). The list of versions, signing and everything else under `/v1/organization` stay closed. This replaces "the Rules of Engagement stay closed to a Member" below for that one read. A Member's Security page (their own passkeys and sessions) is in their bar.

> **As built (slice 26f3, 2026-12-20).** A target can be tagged to one App, and a Campaign takes the tag of its target when it is created. A Member with an admin grant on the App adds (tagged to it), verifies, reads and deletes its targets, and creates, reads (details, requests, findings, report) and stops its Campaigns; a viewer grant reads Campaigns and the target list. An untagged target or Campaign does not exist for a Member (404; a Campaign on one is answered like an unknown target), a target of another App with a viewer grant is 403, and adding a target with no App is 403. A single target shows its verification token, so reading it needs the admin grant. The Rules of Engagement stay closed to a Member: a Member's Campaign runs only on a target the Organization's Owner or Admin signed into the current version, and every start check, limit (one running Campaign per Organization) and step-up applies as before. When an App is deleted its targets and Campaigns stay as the Organization's.

> **As built (slice 26f2, 2026-12-20).** An alert channel can be tagged to one App. An untagged channel is the Organization's and hears of every App's Incidents and safe mode reminders; a tagged one hears of that App's alone. A Member with an admin grant on the App lists, creates, tests, resends confirmations for and deletes channels tagged to it (a viewer grant reads them; an untagged channel does not exist for a Member, and creating one is 403). The webhook destination checks, the email caps and step-up apply as before. Campaigns for a Member follow in 26f3.

> **As built (slice 26f1, 2026-12-20).** An allowlist entry can be tagged to one App. An entry without an App is the Organization's and reaches every App's Policy Bundle, simulation and block check; an entry with an App reaches that App's alone, and a Member with an admin grant on the App lists, adds and removes entries tagged to it (a viewer grant reads them; an Organization-wide entry does not exist for a Member, and adding one is 403). The same range may be listed once per scope. Entries end with their App. Alert channels and Campaigns for a Member follow in 26f2 and 26f3, tagged the same way.

> **As built (slice 26e, 2026-12-20).** A Member with an admin grant may acknowledge or resolve an Incident, reopen a Finding and lift a Containment of that App, and nothing else outside `/v1/apps/:appId`: the gate admits those three routes only for a Member who holds an admin grant somewhere (and holds that Member to passkeys where the operator requires them), and each handler then checks the grant on the row's own App (another App's row is 404, a viewer grant is 403). Ignoring a Finding and blocking an actor stay closed to a Member. Acknowledging or resolving an Incident and lifting a Containment are step-up acts; reopening a Finding is not, for any role, because it only puts a hidden Finding back in the open list (D-270; ignoring one is). All three are audited as before.

> **As built (slice 26d, 2026-12-20).** An Owner can invite an address as `member` with a list of App grants (`viewer` or `admin` per App). The invitation refuses an App that is not the Organization's (404), a repeated App or a bad role (400) and grants on any other role (400). Accepting makes the membership and, in the same database function and only when the membership is made now, the grants, for the Apps that still exist; the invitation is deleted either way. Nothing is mailed, as before.

> **As built (slice 26c, 2026-12-20).** A Member with at least one grant also reads, and only reads, the lists and details of Incidents, Findings and Containments, restricted to the Apps they hold a grant on: the gate (`memberAppGate`) admits only those GET and HEAD paths, and the handlers filter by the granted App ids in SQL (`appIds`); another App's Incident or Finding is 404 like a missing row, and asking for another App by the `app_id` filter returns nothing. Writes on these resources (acknowledging an Incident, reopening a Finding, lifting a Containment) and Campaigns, alert channels and the allowlist stay closed to a Member, whatever the grant. Revoking the last grant closes the routes at the next request.

> **As built (slice 26a, 2026-12-20).** SC-IAM-03 is met in part: roles can be scoped to one App (the API; the Console follows in 26b). A new Organization role `member` has no access by itself; an Owner, signed in and after a step-up, grants a Member one App at a time as `viewer` (reads) or `admin` (reads and writes), audited (`member.app_access.set`, `member.app_access.remove`, ids and role only). The gate is one place, `requireKey`, and it fails closed: a Member reaches only the list of Apps (which shows the granted ones) and the routes under `/v1/apps/:appId` of an App they hold a grant on; every Organization-wide route (members, keys, audit, incidents, containments, Campaigns, alert channels, the Organization itself) answers 403, and the App itself cannot be deleted by a grant. A live stream ends when its grant does. A grant is for a Member only (409 otherwise); leaving the role `member`, removing the member or deleting the App ends it. Where the operator requires passkeys, a Member with an `admin` grant is held to them like an Admin, also when adding or removing a passkey. A grant is made by one statement that holds only for a Member and every role change clears the grants. Owner, Admin and Viewer are unchanged on every App. Not yet: resources keyed by an App outside `/v1/apps/:appId` (incidents, findings, containments, Campaigns, alert channels, allowlist: closed to a Member, so a Member cannot see them even on a granted App; slice 26c), invitations that carry grants (26d) and admin keys scoped to one App.

> **As built (slice 24k, 2026-12-19).** An Owner can reset a member's passkeys after a step-up: every passkey of the member is removed and their sessions end, and the member signs in again with an email code (which may add one passkey, 24e). One `passkey.reset` entry by the Owner. A passkey belongs to the person, so the reset is refused (409 `member-in-other-organization`) when the person is a member of another Organization too; a review found that without this an Owner could reach into another Organization's passkey-only posture. The membership check and the removal are one database function, so they cannot interleave with a membership change. A person in several Organizations, or a single Owner who lost their only passkey, still needs the operator to turn `AR_REQUIRE_PASSKEYS` off.

> **As built (slice 24j, 2026-12-19).** The per-client limit of passkey sign-in challenges (30 live ones per client network) is counted in the database, so it holds across API processes; it was in process memory. Two processes asking at the same instant may pass it by a few.

> **As built (slice 24i, 2026-12-19).** A refused email code or passkey assertion writes one warning line with the kind and an 8-character keyed hash of the client network (the key lives in memory for one run), so an operator can see a run of refusals; the line carries no address, prefix or email. The passkey challenge limit now counts the visitor the Console forwards instead of the Console's loopback address (a defect of 24g: every visitor shared one bucket). It is a log line, not a stored count.

> **As built (slice 24h, 2026-12-19).** Ending a session, ending all the others and rotating a token answer success even if the audit entry cannot be written afterwards, because the change has already happened; the failure is logged as a warning. The cost: in that rare case the change has no audit entry, only a log line.

> **As built (slice 24b5, 2026-12-19).** Acknowledging or resolving an Incident now needs a recent step-up for a member (an admin key is never asked). With this, every sensitive write named so far is gated.

> **As built (slice 24g, 2026-12-19).** A member signs in with a passkey alone: the first factor is no longer only an email code. The server issues a single-use challenge (5 minutes, capped at 5000 open, and 30 per client network in 5 minutes so one client cannot fill the table; found by review) and checks the assertion: signature, counter, relying-party id, origin and the user-verified flag; every refusal is the same `sign-in-failed`. New passkeys are discoverable and need user verification. Email-code sign-in stays, and there is no way yet to forbid it per Organization.

> **As built (slice 24b4, 2026-12-19).** The step-up gate also guards shortening the Event retention (lengthening is not asked), erasing a subject, and making or removing an alert channel. Testing a channel, exporting data and cancelling a deletion stay ungated.

### Tenant isolation

| ID | Control |
|---|---|
| SC-ISO-01 | Row-level security on every tenant table; no service role can bypass it; a cross-tenant access matrix runs in CI. |
| SC-ISO-02 | Analytics queries pass through a service that injects the tenant predicate; row policies are the backstop. |
| SC-ISO-03 | Envelope encryption with a data key per tenant; customer-managed keys for Enterprise. |
| SC-ISO-04 | Caches, log partitions, rate limits and quotas are namespaced per tenant. |
| SC-ISO-05 | One sandbox per Assessment or Campaign, never reused, in a cloud account with no route to the core. |

> **As built (slice 28h, 2026-12-22).** SC-ISO-01: every table with a tenant's rows that a request can touch has row-level security, and every request runs as the role `ar_app`, which owns no table and may not bypass it. The user that owns the tables is exempt from the policies by PostgreSQL's own rule (migration 0068; before it the tables forced the policies on their owner too, which had no effect while the owner was a superuser and hid every row from an ordinary one). Work that spans Organizations is that user's: the lookup of a key, the retention sweep, the probes, the health report. On a server the API checks at every start that `ar_app` is neither superuser nor BYPASSRLS, and neither owns a table nor is a member of the owner of any, and does not start otherwise.

### Cryptography and keys

| ID | Control |
|---|---|
| SC-KEY-01 | Ed25519 for bundles, tokens and remote configuration; ECDSA P-256 for client session keys; AES-256-GCM at rest; HKDF-SHA-256 for derivation; HMAC-SHA-256 for webhooks and pseudonymisation; TLS 1.3 in transit. |
| SC-KEY-02 | Signing keys live in a managed key service backed by hardware, are never exported, and are separated by purpose and environment. Attestation keys rotate daily with overlap; bundle-signing keys quarterly; emergency rotation is rehearsed. |
| SC-KEY-03 | SDKs embed a root verification key. Key sets served over the CDN are themselves signed by that root, so a compromised delivery path cannot introduce keys. |
| SC-KEY-04 | Secrets are held in a secret manager, rotated, and scanned for in code, images and logs. |
| SC-KEY-05 | Each tenant has its own pseudonymisation key; identifiers hashed for one tenant cannot be correlated with another's. |

### SDK and engine supply chain

| ID | Control |
|---|---|
| SC-SUP-01 | Releases are built by a protected pipeline, signed, and published with provenance attestations; two people approve every release; no long-lived publishing credentials. |
| SC-SUP-02 | SDK builds are reproducible; every release ships a software bill of materials. |
| SC-SUP-03 | Guard and Shield cores target zero runtime dependencies; everything else is pinned, reviewed on update and installed with scripts disabled. |
| SC-SUP-04 | Guard is bundled into the customer's build by default, so no third-party script loads at runtime. Any CDN-delivered asset is version-pinned with subresource integrity. |
| SC-SUP-05 | SDK versions roll out in rings (internal → design partners → everyone) with a kill switch and a yank procedure. |
| SC-SUP-06 | Third-party engines are pinned by commit, built from source, scanned, and executed only inside sandboxes. |

> **As built (slice 23, 2026-11-24; updated 2026-12-23).** Since 0.2.0 (2026-12-20) releases are built and published by the workflow *Release SDK* with npm provenance, after the owner has approved the run: one person, so SC-SUP-01 is met in part. SC-SUP-04 and SC-SUP-05 are not met. The rest of this note is about 0.1.0 and the local commands. On 2026-11-28 the owner published version 0.1.0 of `@antireverse/shield-node`, `@antireverse/guard` and `@antireverse/harden` to npm by hand, from a clean checkout of one commit; the signed manifest and bills of materials of that release are in `releases/0.1.0`, and `npm run sdk:record-check -- releases/0.1.0 --online` compares the registry with them. That release has no provenance attestation, was built on the owner's machine and approved by one person. What exists is local: `npm run sdk:pack` builds the four packages, refuses a runtime dependency that is not in `tools/sdk/allowlist.json` (name and exact version), an install script anywhere in the closure and any dependency of Shield or Guard, packs tarballs that two clean builds on one machine reproduce byte for byte, writes a CycloneDX bill of materials for each, and signs a manifest of sizes and SHA-256 digests with the release gate's local key; `npm run sdk:verify -- <dir>` checks a folder against it. These cover parts of SC-SUP-02 and SC-SUP-03 on a developer's machine. The signature is by whoever holds that local key: it is not provenance, and no second person approves. **Scope ownership:** the owner registered the `@antireverse` scope on npm on 2026-11-28 (the owner's statement; the registration and its two-factor settings were not checked from this repository); the three packages above are the only ones under it. Until then nobody held the name, so an install that asked the public registry for an `@antireverse` name could have been answered by whoever registered it; until 2026-11-24 installing Shield's folder from a clone inside a project made such a request. As a second line that does not rest on the scope: no packed package depends on another `@antireverse` package, the source manifests of Shield and Harden no longer list the protocol, and a test with a local registry checks both paths. The procedure and its limits are in the README, "SDK packages".

### Secure development lifecycle

| ID | Control |
|---|---|
| SC-SDL-01 | Any change that touches a trust boundary updates the threat model in its design document. |
| SC-SDL-02 | Every change is reviewed; cryptography, authorization, parsers and sandbox code require a security reviewer. |
| SC-SDL-03 | Static analysis, dependency, secret, infrastructure-as-code and container scanning run on every pull request. |
| SC-SDL-04 | Parsers are fuzzed continuously: policy language, tokens, event schema, bundle analysis. |
| SC-SDL-05 | Test-first development; every security defect gets a regression test that was seen to fail. |
| SC-SDL-06 | Dogfooding: the Console and public site run Guard and Shield; our own Builds must pass the RRS gate; our staging is under continuous Pentest Campaigns. |
| SC-SDL-07 | Independent penetration test yearly, internal red team quarterly, bug bounty after general availability. |

> **As built (slice 31a, 2026-12-22).** SC-SDL-03 is met but for one part: every pull request, every push to main and once a week, CI scans the whole git history for secrets (SC-KEY-04, the code part), our code and workflow files with static analysis (all of them on a pull request too, since slice 31c), and both container images; `npm audit` covers the dependencies. A finding nobody accepted fails; the accepted ones are in `tools/gate/baselines/scan-accepted.json`, each with its reason. The Dockerfile and the compose file are not scanned for bad settings, and logs are not scanned for secrets. The scanners get no secret and no token that can write; those that are not GitHub's own are pinned by digest, and the one that sees secret values has no network. An image vulnerability without a published fix is listed, not failed: the release gate leaves it to a person (OPERATION.md §5.1).

### Infrastructure

| ID | Control |
|---|---|
| SC-INF-01 | Separate cloud accounts per environment and function; private data stores; no public buckets. |
| SC-INF-02 | Edge services enforce rate limits, size limits and schema validation behind CDN-level DDoS protection. |
| SC-INF-03 | Immutable, minimal images; patch deadlines by severity; changes only through infrastructure as code. |
| SC-INF-04 | Prove egress passes an allowlisting proxy; cloud metadata endpoints and private address ranges are denied. |
| SC-INF-05 | Encrypted backups with restore tests on a schedule. |

### Logging, audit and telemetry integrity

| ID | Control |
|---|---|
| SC-LOG-01 | Append-only, hash-chained audit log of administrative and security-relevant actions, visible to the tenant and exportable. |
| SC-LOG-02 | Platform security monitoring: authentication anomalies, privilege changes, signing-key use, mass policy changes, kill-switch use. |
| SC-LOG-03 | Logs carry no secrets and no personal data; fields are allowlisted. |
| SC-TEL-01 | Shield events are authenticated with a per-Environment key; Guard reports are bound to an attestation session; all input is schema-validated and rate-limited. |
| SC-TEL-02 | Automated blocking never rests on client-originated signals alone when the action can affect another Actor; server-observed corroboration is required. |
| SC-TEL-03 | Per-source caps, outlier rejection and human approval for broad actions limit poisoning. |

### AI

| ID | Control |
|---|---|
| SC-AI-01 | Content from artifacts, targets and events is delimited and treated as data. Agents have a tool allowlist, no credentials and schema-validated outputs. |
| SC-AI-02 | Prompt-injection evaluations run in CI with hostile artifacts and hostile target responses. |
| SC-AI-03 | Prompts are minimised and redacted; provider retention terms are recorded per model; tenants can opt out of third-party processing. |
| SC-AI-04 | Step, time and spend ceilings on every agent run; kill switch; refusals recorded as "not attempted". |
| SC-AI-05 | Findings are published as *unverified* until an automated retest reproduces them. |

### Responsible use of Prove

| ID | Control |
|---|---|
| SC-USE-01 | Proof of Ownership for every assessed artifact. |
| SC-USE-02 | Verified Targets with re-verification every 24 h and before each Campaign. |
| SC-USE-03 | Signed Rules of Engagement enforced by the egress allowlist. |
| SC-USE-04 | Eligibility checks: paid plan, verified business identity, account age. |
| SC-USE-05 | Manual review for shared or third-party infrastructure; hosting-provider testing policies respected. |
| SC-USE-06 | Global and per-tenant kill switches; intensity and rate caps. |
| SC-USE-07 | Evidence confined to tenant scope; no public links; sandboxes destroyed after use. |
| SC-USE-08 | Acceptable Use Policy with suspension for violations and a defined process for lawful requests. |

## 8. Privacy and data protection

**Roles.** For telemetry about a customer's end users, the customer is the controller and Airverse the processor; a data-processing agreement and a public sub-processor list apply. For Console accounts, Airverse is the controller.

| Data | Examples | Collected? | Default retention | Notes |
|---|---|---|---|---|
| Source code, unprotected builds | — | **Never** | — | Stay in the customer's CI |
| Build Manifest | Hashes, sizes, profile, costs | Yes | Life of the Build + 13 months | No code |
| Protected artifact | The bundle that ships publicly | Opt-in | Assessment + 30 days | Needed for Prove |
| Guard reports | Signal identifiers, random device identifier, Build; for tamper detection the Build id, file indexes and SHA-256 hashes of the Build's own protected files | Yes | 30 days; a mismatch is kept with its Incident (395 days) with the file path, observed hash, page origin and network prefix | No personal data by design; no URL or page content |
| Request metadata | Method, route template, status, latency, network, country; whether the client had asked for the same object shortly before | Yes | By plan (7 days to 13 months) | No bodies, no query strings, no object identifiers: Shield compares keyed hashes in its own memory and sends yes or no. With an actor key it also sends 16 bits of such a hash for an object that the app gave, so that different ones can be counted: Airverse does not have the key, and the tag of an object differs from client to client. Without an actor key it sends none. It looks for decoy keys in headers, query and body in the customer's process, and sends only the identifier of the decoy |
| What networks read | For a network prefix, a route template and an hour: the most different objects that one client got | Yes | 7 days | A number, to compare with; no address, no actor hash and no object |
| Account reference | Customer's user identifier | Hashed in Shield before sending | Same as events | Airverse never receives the raw value |
| Evidence bundles | Assessment and Campaign output | Yes | 13 months | Tenant-scoped encryption |
| Console account | Name, email, authentication log | Yes | Account lifetime | — |
| Model prompts and outputs | Agent transcripts | Yes, as evidence | 13 months | Subject to provider terms; opt-out available |

**IP addresses.** Default *privacy mode*: Shield sends the address truncated to a prefix (IPv4 /24, IPv6 /48) plus a keyed hash made with the tenant's pseudonymisation key. Counting and blocking use the keyed hash, which Shield recomputes locally for each request — so individual addresses can be blocked without Airverse storing them. *Network mode* (opt-in) sends full addresses, kept at most 7 days in the hot store and then truncated.

**Other rules.**

- Guard's identifier is random, first-party and resettable. It is storage used for security purposes; customers should reflect it in their privacy notices, and local legal review is recommended.
- Regional storage is selectable per Organization; events do not leave the chosen region except as aggregated, non-personal metrics.
- Deletion and access requests: the customer supplies an identifier, it is hashed with the tenant key, and matching records are exported or erased. Tooling is in the Console and API.
- Regulations considered in the design: GDPR, and Indonesia's Personal Data Protection Law (Law No. 27 of 2022). This document is engineering guidance, not legal advice.

## 9. Secure development workflow

Every change follows the same path, the one the methodology references in PRD §19 prescribe:

1. **Design before code** — intent, non-goals, approaches, threat-model delta; approved by a human.
2. **Plan in small tasks** — each with its own test cycle.
3. **Red, green, refactor** — a failing test first; a security fix is only accepted with a regression test that was seen to fail.
4. **Two-axis review** — does it follow our standards, and does it implement the specification.
5. **Evidence before "done"** — the verification command is run and its output read before anything is called complete.
6. **Security gate** — §12 checklist before release.

## 10. Vulnerability management and disclosure

| Severity | Platform fix target | SDK fix target |
|---|---|---|
| Critical | 7 days | Emergency release within 72 h, plus kill switch if needed |
| High | 30 days | 14 days |
| Medium | 90 days | Next scheduled release |
| Low | Best effort | Best effort |

- A `security.txt` file, a dedicated reporting address and a published policy with safe-harbour language.
- Acknowledgement within 2 business days, triage within 5.
- Coordinated disclosure; advisories for every SDK vulnerability with affected versions and upgrade path.
- Severity scored with CVSS v4.0; Findings from Prove use the same scale.

## 11. Security incident response

Platform security incidents use the incident process in OPERATION.md §8 with these additions: evidence preservation before remediation; tenant notification without undue delay and within contractual and legal deadlines; a public post-incident report for anything affecting SDK integrity. Runbooks: signing-key compromise (RB-06), malicious or faulty SDK release (RB-05), suspected sandbox escape (RB-09), suspected cross-tenant exposure (RB-10).

## 12. Release security gate

A release ships only when every line is true:

- [ ] Threat model updated for every changed trust boundary.
- [ ] No open Critical or High vulnerability in code, dependencies or images.
- [ ] Cross-tenant matrix, authorization matrix and privacy schema tests pass.
- [ ] SDK artifacts are reproducible, signed and carry provenance and a bill of materials.
- [ ] Our own Builds pass the RRS gate; no new High Finding from the staging Pentest Campaign.
- [ ] Prompt-injection evaluations pass.
- [ ] Kill switches and rollback were exercised in staging for this release.
- [ ] Audit events exist for every new administrative action.

## 13. Compliance roadmap

| Target | Proposed timing | Notes |
|---|---|---|
| Public security page, sub-processor list, data-processing agreement | At general availability | — |
| SOC 2 Type I, then Type II | Within 6 and 15 months of general availability | Controls here are written to map to the trust criteria |
| ISO/IEC 27001 | After SOC 2 Type II | — |
| Framework mappings in reports | MVP ("should") | MASVS-RESILIENCE, OWASP API Top 10, OWASP Automated Threats |
| Secure development alignment | Ongoing | NIST SSDF practices; SLSA build provenance for SDKs |

Timings are proposals pending your decision on the first customer segment (PRD §17, Q1).

## 14. Residual risks

| Risk | Why it remains | Stance |
|---|---|---|
| A skilled attacker defeats Guard for one Build | The client is under their control | Detect, diversify the next Build, never rely on Guard alone |
| A zero-day in an isolation layer | No isolation is perfect | Separate account, no credentials in sandboxes, short lifetimes |
| An owner misuses a legitimately verified target | Ownership is not intent | Rules of Engagement, audit, Acceptable Use Policy |
| Model behaviour changes between versions | Providers update models | Pin versions, re-baseline RRS on change, show the configuration with every score |
| False confidence from a high RRS | A score invites over-trust | Scope statement next to every score; human red-team calibration |
