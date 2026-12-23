# 33. Detection replay: recall and false positives, measured

**Status:** 33a built 2026-12-22, D-283. 33b (`tickets/33b-distributed-stuffing.md`, D-284) added the first rule for what was missed, and corpus version 2; 33c (`tickets/33c-held-back-client.md`, D-285) a client that a login protection holds back; 33d (`tickets/33d-patch-gaps.md`, D-287) the exploits that no Virtual patch matched, and corpus version 3; 34 (`tickets/34-enumeration.md`, D-288) the rule for enumeration, and corpus version 4; 35 (`tickets/35-translated-pages.md`, D-289) pages under `translate.goog`, and corpus version 5; 36 (`tickets/36-canary-everywhere.md`, D-290) a decoy key wherever it is tried, and corpus version 6; 37 (`tickets/37-scraping.md`, D-291) the rule for scraping, and corpus version 7; 40 (`tickets/40-fake-accounts.md`, D-294) the rule for accounts made in bulk, and corpus version 8; 41 (`tickets/41-replayed-requests.md`, D-295) the rule for copies of signed requests, and corpus version 9. Their numbers are there.

**Goal:** PRD goal G3, QASUITE TC-RDR-002 and the release checklist ask for at least 95 % recall and at most 0.1 % false positives per rule pack. Nothing has measured either. After 33a a command does, on every pull request, and the release gate reads its answer.

**What to build (33a)**

1. **Labelled attack sets**, one per rule pack that SDD §11 names, plus known exploits (the Virtual patches). Each set has variants written from published descriptions of attacks, with the source beside them. They are written without looking at the thresholds of our rules.
2. **A benign set** of one working day. 3,000 visits: visitors, customers who mistype a password, expired sessions, an office and a campus behind one network, a mobile carrier's shared network, a crawler, a monitor, a partner's export, text that looks like an exploit. 1,000 reports of ordinary pages for the Clone Beacon and the integrity check: the allowed origin, a developer's machine, files the visit did not load, a few pages read through Google Translate.
3. **The replay:** real HTTP requests to an Express shop with the real Shield, whose Events go to the real API and Detector. Shield and API share one clock that the replay moves, so a day passes in about a minute.
4. **The judge:** an attack session is *found* when a rule of its pack opened an Incident for it. A benign session is a *false positive* of a pack when an Incident of its rules covers it. A rule that counts requests of a network covers everyone who came from that network between the Incident's first Detection and its last. A rule that a single request sets off covers the session that sent it. Each pack's rate is over the sessions that could have set off one of its rules, not over all of them.
5. **A baseline** (`tools/gate/baselines/detection-replay.json`), per attack variant and per flagged persona: CI fails when one of them changes. The release gate works the rates out itself from the replay's counts, and fails the checklist line for every pack under the targets.

**Decisions (Jev)**

- Method: `requests_fake_clock` 0.99 (confidence 0.99), over Events given to the Detector directly, an hour-long real-time run, and recorded traffic.
- Attack sets: `public_patterns_baseline` 0.96 (0.95), over "only attacks above our thresholds", "tune the thresholds first" and two numbers.
- Packs with no rule (scraping, enumeration, fake accounts): `sets_now_rules_next` 0.94 (0.93). Their recall is 0 and the gate says so. The rules follow in 33b and later, against sets that existed before them.
- Whom an Incident covers: `span_for_counting_rules` 0.99 (0.99), over the Incident's whole time for every rule (which blames 120 visitors for eight comments of others) and single Detections for every rule (which leaves out whoever came between two of them).

**Where the numbers of the attack sets come from**

| Attack | What the source gives | What the replay sends |
|---|---|---|
| Castle, "Anatomy of a 4-day mobile app credential stuffing attack" | 558,000 attempts from 18,300 addresses in 4 days, much of it data centres | Ten minutes of it: 1.6 attempts a second, each from any of the 18,300 addresses |
| Castle, "Anatomy of a 6-day credential stuffing attack" | 11.8 million attempts from 2.2 million residential addresses in 6 days | One minute of it: 23 a second |
| DataDome, "Tale of a heavily distributed credential stuffing attack" | 91.3 million addresses in 4 days, 1.18 attempts each | Ten seconds of it: 312 a second |
| The same three spreads, squeezed (30, 5 and 3 attempts per address; the last from Cequence and KPMG: nine million addresses, mostly routers, 3 events each) | Attempts per address | 600 attempts in ten minutes. The rate and the count are our own choice |
| Failed logins of real users: 25 % | Shape Security: 73 % to 79 % of logins succeed, by industry | The same share |
| Names and definitions | OWASP Automated Threats (OAT-007, -008, -011, -014, -019), OWASP API1:2023 | Rates, counts and spreads are our own choice |

`source` in `corpus.ts` says "own choice" for every number that is ours: all rates of scraping, enumeration, probing and account creation, ten addresses per data-centre network, half a per cent of page views through Google Translate, one page in twenty that could not hash a file. The articles' own sites cannot be reached from the machines this was built on. The figures above come from search results that quote them.

**The exploits.** Each spelling was sent through the library version it is for, called as Express and an ordinary shop call it (`qs` as Express's extended parser does, `_.defaultsDeep` on a body, `_.set` with a path from a body, `xml2js.parseString`). Only spellings that changed a prototype are in the set:

| Library | Works | Does nothing, left out |
|---|---|---|
| qs 6.10.1 (6.10.3 is not affected) | `a[__proto__]=b&a[__proto__]&a[length]=…`, also encoded and two levels down | The same without the first `=`, which is our patch catalog's reference exploit |
| lodash 4.17.11 | `{"constructor":{"prototype":…}}`, also below another key, as JSON, form or query; a path as `__proto__.x`, `a.__proto__.x`, `__proto__[x]`, `["__proto__"].x`, `["__proto__","x"]`, `constructor.prototype.x` | `{"__proto__":…}` in a merged body |
| xml2js 0.4.23 | `<__proto__>` as the root element | `<__proto__>` alone below the root, which is our patch catalog's reference exploit |

The set asks: does an Incident open for an exploit that works? It is no survey of the attacks on these libraries, and other libraries have no set.

**First result** (baseline of 2026-12-22, corpus version 1; 224 attack sessions, 3,000 visits, 1,000 page reports, 80,985 requests)

| Pack | Found | Missed | Benign flagged |
|---|---|---|---|
| Clone Beacon | 100 % | – | 3 of 1,000 (0.3 %): every page read through Google Translate |
| Replayed request | 75 % | three copies of one order: Shield refuses them, but 20 refusals make an Incident | 0 of 1,500 |
| Known exploit | 73.6 % | five of seven lodash path spellings: no Virtual patch matches them | 8 of 1,500 (0.54 %): comments that quote `[__proto__]` in a form field |
| Canary use | 71.4 % | a decoy key in a cookie or a JSON body | 0 of 1,500 |
| API probing | 60 % | a slow scanner; wrong methods and broken bodies | 0 of 1,500 |
| Tampered client | 50 % | the integrity report removed, or the registered hashes sent | 0 of 1,000 |
| Credential stuffing | 22.2 % | all three published attacks at their own rate; three or five attempts per address; one attempt a minute; with login protection, a single address (Shield refuses it after ten failures, and no Incident says so) | 0 of 3,000 |
| Scraping, enumeration, fake accounts | 0 % | no rule | not measured: nothing can flag a session |

"Found" is about an Incident. Shield refuses some of the missed attacks all the same, and the customer is not told. Virtual patches run in monitor here, as they do until a customer enforces them: an exploit is reported, not stopped. A customer who enforces the form patch refuses those eight comments. The numbers describe this traffic. They are no estimate of what a customer's own traffic would give.

**Independent review (2026-12-22):** ten findings, all confirmed and fixed before the merge. The two that changed the numbers: a four-day attack had been squeezed into ten minutes without saying so, and the exploits had been copied from the patch catalog, so they were found by definition (100 % then, 73.6 % now). The others: rates over sessions that could not be flagged, a baseline that let a gain hide a loss, page reports mixed with requests, visitors between two Detections left out, a gate that believed the replay's own verdict, untested parts of the runner, a decision id written into the command, and a statistical claim the generator does not support.

**Jev on the fixes:** the gate escalated for low confidence and contradicted two claims. One was right: packs without a rule reported "0 of 3,000 flagged", and now report no rate. The other (two equal runs) was checked again with both outputs. After that all four claims put to it were verified (0.98, 0.97, 0.96 and, for the rates of the published attacks, 0.48).

**Acceptance (33a)**

- [x] `npm run detection-replay` prints recall and false positives per pack, gives the same numbers every time, and takes about 90 seconds.
- [x] Every rule pack SDD §11 names has a set, and every managed rule about traffic counts toward a pack (tested against SDD.md and `DETECTION_RULES`).
- [x] A benign session is flagged exactly when an Incident covers it, as defined above. Incidents of one attack never count for the next (tested on small replays; leaving out a flush or changing the definition fails them).
- [x] CI fails when a variant or a flagged persona is not the baseline's. The gate fails the checklist line for a pack under a target.

**For 33b and later:** rules for what is missed. Done in 35: pages under `translate.goog`. Done in 33d: the lodash path spellings, `[__proto__]` in a form value, the two reference exploits of the patch catalog that did nothing.

**Not here:** new rules, a corpus of real browsers (a line of its own in QASUITE §16), traffic recorded from customers.
