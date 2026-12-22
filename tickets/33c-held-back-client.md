# 33c. A client that a login protection holds back

**Status:** built 2026-12-22, D-285.

**Goal:** an App with a login protection is told of a client that guesses passwords, as an App without one is. The detection replay (ticket 33) found the opposite: one address that tries 400 stolen passwords, or guesses at one account for ten minutes, opens "Failed sign-in burst" on an App without a Rule and nothing on an App with the recommended one. In monitor mode, the default of the preset, every one of those guesses reaches the app.

**Why it happened.** A login protection lets an address fail 10 logins in 5 minutes. From then on Shield throttles it (429 in enforce mode, only recorded in monitor mode). "Failed sign-in burst" (Medium, 30 per network in 5 minutes) leaves out what a login protection covers, so that a wave of failed logins opens one Incident and not two. "Credential stuffing" (High, 50) takes those, and counts a throttled client once per 5 minutes, because one client that retries is no wave (D-064). One address is then 10 failures and one throttled client: 11 of 50.

**What to build**

1. "Failed sign-in burst" also counts a client that keeps trying after a login protection throttled it: from its second throttled login in the 5-minute window on. Enforced, Shield's 429 is the refusal. In monitor mode the app's own 401 or 403 is; a login it accepted is no failure.
2. Every Event counts toward at most one of the two rules, in the Detector as in the evidence of an Incident.
3. For 10 minutes after "Credential stuffing" was reached for a network, its throttled logins do not count: that wave has its Incident. The time starts again while at least two of its clients were throttled in the last 5 minutes. Failed logins on routes without a login protection always count.
4. Severity, threshold, grouping and Containment stay as they are. No new rule, no migration, no new Shield.

**Decisions (Jev)**

- What should happen: `burst_counts_held_back` 0.95 (confidence 0.94), over a new rule (0.01), a High Incident for one client (0) and leaving it (0).
- Which throttled logins count: `repeats_that_failed` 0.75 (0.71), over every throttled login (0), every refused one (0.02) and a window per client (0.02).
- When the 10 minutes start again (after the review): `while_two_clients` 0.79 (0.75), over every throttled login of the network, which would hide one client that stays, and never.
- One Incident for a wave: `memory_ten_minutes` 0.34 (**0.23**, weak), over the database's active Incident however old (0.23), a recent one (0.05) and joining the High Incident (0.04). Jev marked "two rules reached in one batch of Events do not open two Incidents" contradicted, and it is right: see the first limit.

The owner's decision D-064 is about the High Incident, and that is as it was. Its plan (slice 08, A7) also kept a single client that retries out of "Failed sign-in burst"; that part changes, at Medium, to what an App without a login protection has. The change and the weak answer are told to the owner.

**Honest limits**

- When one address of a network guesses alone and others join later, the Medium Incident is there before the High one: two Incidents, in the order in which the attack grew. A wave that begins all at once, each client with many parallel logins, can open both too.
- With the login protection the Medium Incident takes 41 failed logins of one client in 5 minutes: 10 up to the limit, the first throttled one, and 30 more. Without it, 30. In enforce mode a client that tries every 8 or 9 seconds stays between the two and is not told.
- Where two login protections cover one route, Shield can throttle with one of them and stamp the other. Such a throttle counts toward neither rule. This is older than this slice; the correction belongs in Shield.
- After a restart in the middle of a wave the Detector has forgotten it, and a Medium Incident may open beside the High one.
- The evidence of a Medium Incident leaves out the logins of a wave by the times of its Detections. Of a wave that went on without a further Detection it can show more than was counted.
- A shared address, such as a mobile carrier's, whose people the login protection locks out, opens the Medium Incident in enforce mode, even if their passwords are right: Shield does not let the app look. That is worth knowing, but it is no attack.
- One attempt a minute stays under the login protection's limit and is not told.

**Result** (baseline of 2026-12-22, corpus version 2)

| | Before | After |
|---|---|---|
| Credential stuffing found | 32 of 44 (72.7 %) | 36 of 44 (81.8 %) |
| of these, one address or one account, with a login protection | 0 of 4 | 4 of 4 |
| Benign visits flagged | 0 of 6,280 | 0 of 6,280 |

Nothing changed for the other packs. Still missed: one attempt a minute (4 sessions) and the 4-day attack among ten times as many real logins (4 sessions).

**Acceptance**

- [x] A client that goes on after a login protection throttled it opens a Medium Incident at its 30th further attempt, in enforce and in monitor mode.
- [x] A wave of many clients opens the High Incident only, also when it goes on for half an hour, in enforce and in monitor mode.
- [x] A login that the app accepted in monitor mode, and a plain request limit, count toward nothing.
- [x] The evidence shows the attempts that were counted, and the client can be contained from the Incident.
- [x] The two sessions of the replay that were found only without a Rule are found with one.

**Review.** An independent review reproduced seven findings. Corrected, each with a test that failed first or, for the first, a measurement:

| Finding | Now |
|---|---|
| High: the evidence asked for each throttled login whether an earlier one of its client exists. 2,000 of them among 200,000 other Events took 83 s, and "Credential stuffing" had the same query before this slice | One pass over the network's span. PostgreSQL 16, with 200,000 other Events in the same span: 2,000 throttled logins 0.5 to 1.3 s, 20,000 0.6 to 1.5 s, 100,000 1.4 to 2.5 s |
| Medium: in monitor mode a wave of a few clients opened a Medium Incident after 10 minutes | The 10 minutes start again while two clients go on |
| Medium: the evidence of a Medium Incident showed logins of the wave that it had not counted | Left out |
| Medium: "never told less" was not true in two cases | Written down as limits |
| Low: a wave that begins all at once can open both Incidents | Written down as a limit |
| Low: a login that arrived late could count toward both rules | Only the clients of the last 5 minutes are asked |
| Low: with an older Shield and a Policy published in the middle of an attack, an Incident can show 29 logins and say 30 | Left: older than this slice |

Of 29 deliberate changes to the new code the tests catch 28. The last one only makes the evidence query read more.

**Not here:** one attempt a minute from one address; two login protections on one route (Shield); the packs without a rule.
