# 33b. Credential stuffing spread over many networks

**Status:** built 2026-12-22, D-284.

**Goal:** the three published attacks in the detection replay send one stolen password per address, from thousands of networks. Every rule of ours counts per network, so none of the three opens an Incident (ticket 33). After 33b an App hears of such an attack within minutes, without publishing a Rule and without a new Shield.

**What to build**

1. A managed rule `distributed-stuffing`, "Distributed credential stuffing", High. It is about a sign-in route of an App Environment, not about a network.
2. It fires when all three hold:
   - within five minutes, sign-ins on the route were refused (401, 403 or 429) for **100 different networks**;
   - **at least half of the networks** that tried in that time were kept out: more of their sign-ins refused than accepted (2xx or 3xx; any other answer counts for neither);
   - they are **at least three times as many** as is usual there. Usual is the greatest of the median of equally long spans 1, 2, 3, 6 and 12 hours earlier, the same time yesterday, and the same time a week ago. A span in which nobody used the route says nothing, nor does one that a Detection of this route covers.
3. A **sign-in route** is one that a login protection covers, or a POST whose last path segment is a common name for it: `login`, `signin`, `logon`, `authenticate`, `session` or `sessions`, in any case, with `-` or `_` anywhere.
4. One Incident per App, Environment and route. It has no network. It names the route, and each Detection says how many sign-ins were refused and from how many networks.
5. The Console says what to do: blocking networks does not help; a Rule that requires a signed request, a second factor and a look at the accounts that signed in do. A login protection counts per address and stays below its limit here.

**Why these three.** A fixed number of failures would alarm large customers every day: a shop with a million sign-ins a day refuses about 870 every five minutes. A flash sale multiplies good and bad sign-ins alike, so most networks get in. Devices that keep trying an old password are refused every hour, and the earlier hours say so. An app that answers 401 to ask for a second factor lets the same network in a moment later. Networks are compared and not sign-ins, because one address could otherwise hide the attack by sending good or broken requests.

**Decisions (Jev)**

- Order: `stuffing_app_wide` 0.93 (confidence 0.92), over the patch gaps, scraping and enumeration, four small signals, and fake accounts.
- What makes it fire: `networks_share_and_usual` 0.55 (**0.48**, weak), over a share alone (0.17), a learned average (0.06) and a fixed number (0). Jev marked "survives a restart" as contradicted: the networks counted so far, at most five minutes of them, are lost with the process. The share and the usual level come from the database.
- Routes: `protected_or_named` 0.61 (**0.54**), over every POST route (0.07), protected routes only (0.02) and every route (0).
- A rule of its own: `new_rule` 0.71 (0.65), over the existing rule with another grouping (0.02) or a scope field (0.15).

After the review:

- What the share is of: `majority_networks` 0.66 (0.60), over sign-ins as before (0.05), sign-ins with a cap per network (0) and networks with any refusal (0).
- What is usual: `median_or_same_time` 0.73 (0.68), over the greatest of all spans (0.05), the same time only (0.01) and the median alone (0).
- After a resolve: `never_usual` 0.72 (0.66): the minutes of an attack stay left out, whatever became of its Incident; over counting them once it is resolved (0.03) or after a week (0.02).
- The cost of the read: Jev leaned to a table of counts per route and minute, written at ingest, 0.56 (**0.49**, weak), over leaving it (0.26), an index for some Events (0.09) or for all (0). **We left it, against Jev's lean:** the table would make every Event of every App more expensive to store, for a read that happens only when a hundred networks are being refused, off the request path, and within the 10 seconds a Detection may take. The numbers are below; the table can be added when an App of that size exists.

The weak answers are about how a rule works inside, and a change in one file or one table changes them. They are told to the owner.

**Honest limits**

- An attack from fewer networks than get in during the same minutes does not reach the share. The replay has a variant that shows it.
- An App that answers a wrong password with 200, 400 or 422 is not seen. No rule about sign-ins sees it.
- A sign-in service that breaks and refuses everybody looks the same. So does the end of all sessions at once, when a login protection covers the route that renews them (without one, `/session/refresh` is no sign-in route).
- A sign-in route under another name needs a login protection. Shield says in its Events which one matched; every published version does (0.1.0 and later).
- Networks that many attackers and customers share count as let in when more of their sign-ins succeed than fail.
- An attack from fewer than 100 networks in five minutes is left to the rules per network.
- In the first hour of an App nothing says what is usual. A login route that always refuses most logins opens an Incident then and keeps it current, because the minutes a Detection covers do not count as usual (an attack of days would become usual otherwise). Acknowledging it stops further alerts; resolving it opens a new one.
- An attack that stayed under the share yesterday raises what is usual today.

**What it costs.** The Detector keeps at most 100 networks per route and asks the database at the hundredth, then not again for a minute. Measured on PostgreSQL 16, a tenth of the requests being logins:

| Requests a second of the App | The hundred came within a minute | They took five minutes |
|---|---|---|
| 100 | 0.09 s | 0.45 s |
| 1,000 | 0.9 s | 4.3 s |

**Result** (baseline of 2026-12-22, corpus version 2: 232 attack sessions, 6,280 visits, 1,000 page reports, about two minutes)

| | Before | After |
|---|---|---|
| Credential stuffing found | 8 of 36 (22.2 %) | 32 of 44 (72.7 %) |
| of these, the three published attacks at their own rate | 0 of 12 | 12 of 12 |
| Benign visits flagged | 0 of 3,000 | 0 of 6,280 |

Still missed: a single address that a login protection holds back (33c), one attempt a minute, and the 4-day attack among ten times as many real logins. Nothing changed for the other packs.

New in the corpus: a flash sale (on each target 1,000 customers in ten minutes, a quarter of their logins mistyped: more than 110 networks refused within five minutes), an app whose sessions all ended at once (500 phones ask `POST /api/session/refresh` and are refused), devices that try an old password every hour (70 at the start of the day, 140 at the end, on each target), and the 4-day attack among as many and ten times as many real logins. Without the comparison with other hours, the rule flags 3,198 of the 6,280 visits; without the share, 1,786. These sessions count for credential stuffing alone unless another pack flags them: they would only make the other packs' rates look better. Each attack session now has eight days without traffic before it, so that one attack is not what is usual for the next.

**Acceptance**

- [x] The three published attacks and the two spread ones open an Incident in the replay, with and without a Rule.
- [x] A flash sale, an app that signs everybody out, devices with an old password, and a route that refuses as many networks at other hours, yesterday or a week ago open none.
- [x] One address cannot hide the attack, whatever it sends.
- [x] One attack opens one Incident per route, which stays current while the attack goes on.
- [x] The Incident page shows the route, the refused sign-ins as evidence, and no way to block a network that is not there.
- [x] The Detector asks the database at most once a minute per route.

**Independent review** (Rule 2, on commit 200efc7). Eleven findings, each reproduced by the reviewer, all fixed test-first or written down as a limit:

| | Finding | Now |
|---|---|---|
| High | One address sending good or broken sign-ins brought the share of refused sign-ins under half | Networks are compared, not sign-ins |
| Medium | A route that refuses most sign-ins alarmed every morning: the median of the last hours was the night | The same time yesterday and a week ago count by themselves |
| Medium | After a second attack, everything between the first and the second was left out of what is usual | Only the minutes a Detection covers are left out |
| Medium | In a large attack the route's quiet minute was pushed out of the Detector's memory, and the database was asked every ten seconds | The route stays the newest while it is quiet |
| Medium | Shield records its own 429 under the Rule's path (`/api/auth/*`), so one attack opened two Incidents | Shield's own answers do not count |
| Medium | The replay passed without the comparison with other hours | Devices with an old password |
| Low | Arrival time and Event time mixed; batches out of order gave an Incident of one sign-in; a repeated refusal did not renew its network; `(mount)/login` was no sign-in route; the Console said each network sends only a few logins | Fixed |

A deliberate change to each part of the rule (38 of them) now fails a test.

**Not here:** a single address that a login protection holds back (`tickets/33c-held-back-client.md`), one attempt a minute from one address.
