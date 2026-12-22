# 33c. A client that a login protection holds back

**Status:** built 2026-12-22, D-285.

**Goal:** an App with a login protection is never told less than an App without one. The detection replay (ticket 33) found the opposite: one address that tries 400 stolen passwords, or guesses at one account for ten minutes, opens "Failed sign-in burst" on an App without a Rule and nothing on an App with the recommended one. In monitor mode, the default of the preset, every one of those guesses reaches the app.

**Why it happened.** A login protection lets an address fail 10 logins in 5 minutes. From then on Shield throttles it (429 in enforce mode, only recorded in monitor mode). "Failed sign-in burst" (Medium, 30 per network in 5 minutes) leaves out what a login protection covers, so that a wave of failed logins opens one Incident and not two. "Credential stuffing" (High, 50) takes those, and counts a throttled client once per 5 minutes, because one client that retries is no wave (D-064). One address is then 10 failures and one throttled client: 11 of 50.

**What to build**

1. "Failed sign-in burst" also counts a client that keeps trying after a login protection throttled it: from its second throttled login in the 5-minute window on. Enforced, Shield's 429 is the refusal. In monitor mode the app's own 401 or 403 is; a login it accepted is no failure.
2. Every Event counts toward at most one of the two rules, in the Detector as in the evidence of an Incident.
3. For 10 minutes after "Credential stuffing" was reached for a network, its throttled logins do not count: that wave has its Incident. Failed logins on routes without a login protection always count.
4. Severity, threshold, grouping and Containment stay as they are. No new rule, no migration, no new Shield.

**Decisions (Jev)**

- What should happen: `burst_counts_held_back` 0.95 (confidence 0.94), over a new rule (0.01), a High Incident for one client (0) and leaving it (0).
- Which throttled logins count: `repeats_that_failed` 0.75 (0.71), over every throttled login (0), every refused one (0.02) and a window per client (0.02).
- One Incident for a wave: `memory_ten_minutes` 0.34 (**0.23**, weak), over the database's active Incident however old (0.23), a recent one (0.05) and joining the High Incident (0.04). Jev marked "two rules reached in one batch of Events do not open two Incidents" contradicted, and it is right: see the first limit.

The owner's decision D-064 is about the High Incident, and that is as it was. Its plan (slice 08, A7) also kept a single client that retries out of "Failed sign-in burst"; that part changes, at Medium, to what an App without a login protection has. The change and the weak answer are told to the owner.

**Honest limits**

- When one address of a network guesses alone and others join later, the Medium Incident is there before the High one: two Incidents, in the order in which the attack grew.
- After a restart in the middle of a wave the Detector has forgotten it, and a Medium Incident may open beside the High one.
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
- [x] A wave of many clients opens the High Incident only, also when it goes on for half an hour.
- [x] A login that the app accepted in monitor mode, and a plain request limit, count toward nothing.
- [x] The evidence shows the attempts that were counted, and the client can be contained from the Incident.
- [x] The two sessions of the replay that were found only without a Rule are found with one.

**Not here:** one attempt a minute from one address; the packs without a rule.
