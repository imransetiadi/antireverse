# 33b. Credential stuffing spread over many networks

**Status:** built 2026-12-22, D-284.

**Goal:** the three published attacks in the detection replay send one stolen password per address, from thousands of networks. Every rule of ours counts per network, so none of the three opens an Incident (ticket 33). After 33b an App hears of such an attack within minutes, without publishing a Rule and without a new Shield.

**What to build**

1. A managed rule `distributed-stuffing`, "Distributed credential stuffing", High. It is about a sign-in route of an App Environment, not about a network.
2. It fires when all three hold:
   - within five minutes, sign-ins on the route were refused (401, 403 or 429) for **100 different networks**;
   - **at least half** of all sign-ins on the route in that time were refused;
   - **at least three times as many networks** were refused as is usual there. Usual is the median of equally long spans 1, 2, 3, 6, 12 and 24 hours earlier in which the route was used.
3. A **sign-in route** is one that a login protection covers, or a POST whose last path segment is a common name for it: `login`, `signin`, `logon`, `authenticate`, `session` or `sessions`, in any case, with `-` or `_` anywhere.
4. One Incident per App, Environment and route. It has no network. It names the route, and each Detection says how many sign-ins were refused and from how many networks.
5. The Console says what to do: blocking networks does not help; a Rule that requires a signed request, a second factor and a look at the accounts that signed in do. A login protection counts per address and stays below its limit here.

**Why these three.** A fixed number of failures would alarm large customers every day: a shop with a million sign-ins a day refuses about 870 every five minutes. A flash sale multiplies good and bad sign-ins alike, so the share stays near a quarter. A route that always refuses, such as an app that answers 401 to ask for a second factor, is ordinary for that App, and the earlier hours say so.

**Decisions (Jev)**

- Order: `stuffing_app_wide` 0.93 (confidence 0.92), over the patch gaps, scraping and enumeration, four small signals, and fake accounts.
- What makes it fire: `networks_share_and_usual` 0.55 (**0.48**, weak), over a share alone (0.17), a learned average (0.06) and a fixed number (0). Jev marked "survives a restart" as contradicted: the networks counted so far, at most five minutes of them, are lost with the process. The share and the usual level come from the database.
- Routes: `protected_or_named` 0.61 (**0.54**), over every POST route (0.07), protected routes only (0.02) and every route (0).
- A rule of its own: `new_rule` 0.71 (0.65), over the existing rule with another grouping (0.02) or a scope field (0.15).

The two weak answers are about how a rule works inside, and a line in one file changes them. They are told to the owner.

**Honest limits**

- An attack smaller than about half of the App's own sign-ins in the same minutes does not reach the share. The replay has a variant that shows it.
- An App that answers a wrong password with 200, 400 or 422 is not seen. No rule about sign-ins sees it.
- A sign-in service that breaks and refuses everybody looks the same.
- A sign-in route under another name needs a login protection.
- An attack from fewer than 100 networks in five minutes is left to the rules per network.
- In the first hour of an App nothing says what is usual. A login route that always refuses most logins opens an Incident then and keeps it current, because hours under an Incident do not count as usual (an attack of days would become usual otherwise). Acknowledging it stops further alerts; resolving it opens a new one.
- An attack that stayed under the share yesterday raises what is usual today.

**What it costs.** The Detector keeps at most 100 networks per route and asks the database at the hundredth, then not again for a minute. Measured on PostgreSQL 16 with 100 requests a second of one App, a tenth of them logins: 50 ms when the hundred came within a minute, 270 ms when it took five.

**Result** (baseline of 2026-12-22, corpus version 2: 232 attack sessions, 6,000 visits, 1,000 page reports, 105,402 requests, about two minutes)

| | Before | After |
|---|---|---|
| Credential stuffing found | 8 of 36 (22.2 %) | 32 of 44 (72.7 %) |
| of these, the three published attacks at their own rate | 0 of 12 | 12 of 12 |
| Benign visits flagged | 0 of 3,000 | 0 of 6,000 |

Still missed: a single address that a login protection holds back (33c), one attempt a minute, and the 4-day attack among ten times as many real logins. Nothing changed for the other packs.

New in the corpus: a flash sale (on each target 1,000 customers in ten minutes, a quarter of their logins mistyped: more than 110 networks refused within five minutes), an app whose sessions all ended at once (500 phones ask `POST /api/session/refresh` and are refused), and the 4-day attack among as many and ten times as many real logins. These sessions count for credential stuffing alone unless another pack flags them: they would only make the other packs' rates look better. Each attack session now has a day without traffic before it, so that one attack is not what is usual for the next.

**Acceptance**

- [x] The three published attacks and the two spread ones open an Incident in the replay, with and without a Rule.
- [x] A flash sale, an app that signs everybody out, and a route that refuses as many networks at other hours open none.
- [x] One attack opens one Incident per route, which stays current while the attack goes on.
- [x] The Incident page shows the route, the refused sign-ins as evidence, and no way to block a network that is not there.
- [x] The Detector asks the database at most once a minute per route.

**Not here:** a single address that a login protection holds back (33c), one attempt a minute from one address.
