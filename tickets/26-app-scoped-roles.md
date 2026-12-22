---
title: "Ticket 26 — roles per App (SC-IAM-03)"
project: anti-reverse
doc: TICKET
slice: 26
status: stage a in progress
updated: 2026-12-20
language: en
---

# 26: a member's role can be scoped to one App

**Owner's decision (2026-12-20, "Peran per App, bukan per Organization. Ini yang paling besar. approve"):** build roles per App. Jev picked the staging below at confidence 1.0 (`grants_on_app_routes_first`) over all-resources-at-once, app-scoped keys first, and row-level security by App first.

## Model

- A new Organization role `member`: no access by itself. Owner, Admin and Viewer keep exactly what they have now, on every App.
- A table of per-App grants: `(organization, user, app) → admin | viewer`. A grant is allowed only for a `member`; an Admin or Viewer already reaches every App.
- Effective access of a `member` on an App route: the grant's role (viewer: read only; admin: as an Organization Admin on that App). No grant: 403. Everything that is not under `/v1/apps/:appId` is closed to a `member` (fail closed), except the list of Apps, which is filtered to the grants.
- Who manages grants: an Owner, signed in, after a step-up, audited (`member.app_access.set`, `member.app_access.remove`), like changing a role. Deleting an App stays with the Organization's Owner and Admin.
- Any change of role removes the member's grants (a Member starts from nothing); so does removing the member; deleting an App removes its grants.
- A live stream of an App ends when the grant is revoked.

## Stages (each its own PR, test first, independent review)

- **26a** API: migration, grants, the gate in `requireKey`, grant routes, filtered App list.
- **26b** Console: the role `member` in the member list, a per-App access panel (done, inline panel per Member row; the shell for a scoped Member stays open).
- **26c** App-keyed reads outside `/v1/apps/:appId` (done: lists and details of Incidents, Findings and Containments, filtered by grants; writes, Campaigns, alert channels and allowlist stay closed to a Member).
- **26d** Invitations that carry grants (done: `member` is invitable with a list of grants, copied on accepting).
- **26e** Member writes (done): acknowledge an Incident, reopen a Finding, lift a Containment, with an admin grant on the row's App.
- **26f** Member manages Campaigns, alert channels and the allowlist (owner approved 2026-12-20). Jev 0.9 (D-261): tag each resource to an App so a Member never reaches another App. 26f1 allowlist (done), 26f2 alert channels (done), 26f3 Campaigns and targets (done: migration 0064). **26g** admin keys per App (done: migration 0065). **26h** Console: 26h1 keys page (done), 26h2 App select and "Applies to" column on allowlist, channels and targets (done), 26h3 scoped Member shell (done).
- **26i** (done) What the catch-up review of 26a to 26h found in the Console (2026-12-22): no page opened for a Member (the session guard reads `GET /v1/organization`, which the gate refused); two Prove pages could not load the Rules of Engagement; four forms lost the chosen App after a refusal and then made an Organization-wide row or key. D-267, D-268.
- **26j** (done) The same review's findings in the API: access is decided again once the body has arrived and after a network lookup; a taken host does not say whose it is; the audit log filtered by App shows the changes to that App's rows; an App's admin key claims no Organization; the document no longer says that reopening a Finding is a step-up act. D-270, D-271.

## Acceptance of 26j

1. Access that ends while a request's body arrives, or while `POST /v1/alert-channels` or `POST /v1/targets/:id/verify` waits for the network, writes nothing: a grant removed or lowered (403), a session signed out, a key revoked or expired (401), an Admin made a Viewer or a Member (403). A Member who is still let in by another App gets 404.
2. Adding a host held by a target the Member cannot see answers 409 `target-unavailable`, with a text that says whom to ask; a host whose target they see, and any host for an Owner or Admin, stays `target-duplicate`. The Console shows the text beside the host field.
3. `GET /v1/audit?app_id=A` lists every change that a request or a Campaign's run makes to App A's allowlist entries, alert channels and their recipients, targets, Campaigns and admin keys; App B's list holds none of them.
4. `POST /v1/me/organizations/claim` refuses an admin key made for one App like a wrong key.
5. `POST /v1/campaigns` and every operator route answer 413 to a body over the limit.

## Acceptance of 26i

1. A signed-in Member, with or without a grant, reads the id, name and creation time of their own Organization (`GET /v1/organization`), and nothing below it; removed from the Organization, they are refused.
2. In a browser, a Member with an admin grant on one App opens every page their bar offers, verifies a host, launches a Campaign on it, and is asked to choose an Organization once removed.
3. `GET /v1/rules-of-engagement/current` answers a Member (and an admin key made for one App) with the limits, the targets of their Apps only, no contacts, and `partial: true`; an Owner's, Admin's and Viewer's answer is unchanged.
4. After a refusal the never-block, alert channel, target and admin key forms keep the chosen App, and the key form keeps the expiry; also after two equal refusals, and the alert channel form keeps its kind.
5. A Member without a grant reads "No App of this Organization is shared with you yet" on every list page and on Apps, never the outage screen, and is offered no New App.
6. A Member sees safe mode and the Guard switch of their own Apps, of no other App.
7. Data controls shows a Member no control. While a deletion is pending they land on the Organization chooser, which says why.

## Acceptance of 26a

1. Existing members: no test of Owner, Admin or Viewer changes outcome.
2. A `member` with a viewer grant reads that App's routes and is refused a write; with an admin grant also writes there; on another App, or any route outside `/v1/apps/:appId`, is refused 403; `GET /v1/apps` lists only the granted Apps.
3. Deleting the App itself is refused to a `member` even with an admin grant (no route deletes an App today: the gate refuses it for when one does, tested on the gate).
4. Grant routes: Owner only, step-up, audited, an unknown App or member is 404, a target that is not a `member` is 409 `member-has-organization-access`, a bad role is 400.
5. Changing a member's role away from `member`, removing the member, or a revoked grant ends the access at the next request, including a stream.
6. Passkey-only operators (SC-IAM-01): a `member` with an admin grant is held to passkeys like an Admin, in the gate and in the passkey routes (the independent review found the second half missing; fixed test first).
7. A grant is inserted by one statement that holds only for a `member` (the review's race suspicion); every role change clears the grants.
