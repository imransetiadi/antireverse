# 33. Detection replay: recall and false positives, measured

**Status:** 33a built 2026-12-22, D-283. 33b (rules for what is missed) next.

**Goal:** PRD goal G3, QASUITE TC-RDR-002 and the release checklist ask for at least 95 % recall and at most 0.1 % false positives per rule pack. Nothing has measured either. After 33a a command does, on every pull request, and the release gate reads its answer.

**What to build (33a)**

1. **Labelled attack sets**, one per rule pack that SDD §11 names, plus known exploits (the Virtual patches). Each set has variants written from published descriptions of attacks, with the source beside them. They are written without looking at the thresholds of our rules.
2. **A benign set** of 3,000 sessions of one working day: visitors, customers who mistype a password, expired sessions, an office and a campus behind one network, a mobile carrier's shared network, a crawler, a monitor, a partner's export, text that looks like an exploit.
3. **The replay:** real HTTP requests to an Express shop with the real Shield, whose Events go to the real API and Detector. Shield and API share one clock that the replay moves, so a day passes in about a minute.
4. **The judge:** an attack session is *found* when a rule of its pack opened an Incident for it. A benign session is a *false positive* of a pack when an Incident of its rules covers one of its requests.
5. **A baseline** (`tools/gate/baselines/detection-replay.json`): CI fails when a pack's recall falls or its false positives rise. The release gate fails the checklist line for every pack under the targets.

**Decisions (Jev)**

- Method: `requests_fake_clock` 0.99 (confidence 0.99), over Events given to the Detector directly, an hour-long real-time run, and recorded traffic.
- Attack sets: `public_patterns_baseline` 0.96 (0.95), over "only attacks above our thresholds", "tune the thresholds first" and two numbers.
- Packs with no rule (scraping, enumeration, fake accounts): `sets_now_rules_next` 0.94 (0.93). Their recall is 0 and the gate says so. The rules follow in 33b and later, against sets that existed before them.

**Where the numbers of the attack sets come from**

| Variant | Source |
|---|---|
| Stuffing, about 1.2 attempts per address | DataDome, "Tale of a heavily distributed credential stuffing attack": 91.3 million addresses, 1.18 attempts each |
| Stuffing, about 3 per address | Cequence/KPMG report: nine million addresses, mostly routers, 3 events each |
| Stuffing, about 5 per address | Castle, "Anatomy of a 6-day credential stuffing attack": 11.8 million attempts from 2.2 million residential addresses |
| Stuffing, about 30 per address, data centres | Castle, "Anatomy of a 4-day mobile app credential stuffing attack": 558,000 attempts from 18,300 addresses |
| Failed logins of real users: 25 % | Shape Security, login success of 73 % to 79 % by industry |
| Names and definitions | OWASP Automated Threats (OAT-007, -008, -011, -014, -019), OWASP API1:2023 |

No published rate per client was found for scraping, enumeration and account creation. Their speeds (fast, one every few seconds, spread over addresses) are our own choice and are marked so in the code.

**First result** (baseline of 2026-12-22, corpus version 1; 205 attack sessions, 3,000 benign sessions, 59,194 requests)

| Pack | Found | Missed | Benign flagged |
|---|---|---|---|
| Clone Beacon | 100 % | – | 0 |
| Known exploit | 100 % | – | 14 (0.47 %): comments that quote `[__proto__]` in a form field |
| Replayed request | 75 % | three copies of one order: Shield refuses them, but 20 refusals make an Incident | 0 |
| Canary use | 71.4 % | a decoy key in a cookie or a JSON body | 0 |
| API probing | 60 % | a slow scanner; wrong methods and broken bodies | 0 |
| Tampered client | 50 % | the integrity report removed, or the registered hashes sent | 0 |
| Credential stuffing | 28.5 % | one to five attempts per address from many networks; one attempt a minute; with login protection, a single address (Shield refuses it after ten failures, and no Incident says so) | 0 |
| Scraping, enumeration, fake accounts | 0 % | no rule | 0 |

"Found" is about an Incident. Shield refuses some of the missed attacks all the same, and the customer is not told.

**Acceptance (33a)**

- [x] `npm run detection-replay` prints recall and false positives per pack, gives the same numbers every time, and takes about 80 seconds.
- [x] Every rule pack SDD §11 names has a set, and every managed rule about traffic counts toward a pack (tested against SDD.md and `DETECTION_RULES`).
- [x] A benign session is flagged exactly when an Incident covers its network, target and time. Incidents of one attack never count for the next (tested on small replays).
- [x] CI fails when a number is not the baseline's. The gate fails the checklist line for a pack under a target.

**Not here:** new rules (33b and later), a corpus of real browsers (a line of its own in QASUITE §16), traffic recorded from customers.
