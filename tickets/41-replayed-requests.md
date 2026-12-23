# 41. A copy of a signed request is told

**Status:** built 2026-12-23, D-295.

**Goal:** a customer hears that somebody sends a signed request again. Guard signs each request with a number that is used once. Shield recognises a second request with the same signature, and where a Rule requires a signature under enforce it refuses it. But nobody is told: 20 refusals of one network in 5 minutes open an Incident (`blocked-burst`), and in monitor, the default, the app carries the order out again and nothing opens at all. In the detection replay (ticket 33) the same order sent three times more is found 0 times of 6.

**Why not every copy.** An honest browser sends a request again by itself. Measured on 2026-12-23 with Chromium against a server that reads the request and then drops the connection:

| Open connections | Copies of one signed POST, the first one included | When |
|---|---|---|
| 1 | 2 | At once, and as long after as the server took to drop the connection |
| 2 | 3 | |
| 4 | 5 | |
| 6, the most to one host | 7 | |
| any, and the answer had begun | 1 | |

A proxy (nginx, Envoy) does the same after a broken connection or a timeout, and after a 5xx where so set. So a number of copies says little. But hardly any of them sends a request again once it has an answer, and whoever copied a request does. What an answer is took a second look (the reviewer's, in Chromium): after a 401 with a challenge, a 408, a 421 and a redirect to the same address the browser sends the very request again, and that is no copy to tell of. After a 425, a 429 and a 503 it does not.

**What to build**

1. **Shield** remembers with each number how many requests came with it, and how many of them it had answered or was still answering. No answer is a 5xx, a 401, 407, 408 or 421, a redirect after which the browser sends the same request again (to the same address with the same method: after a POST only 307 and 308), and one that broke off. The Event of a replayed request says both: `signature.copy` (2 is the first copy) and `signature.others_answered`. It is counted when the response of the copy closes: by then the end of an older connection has been noticed too, and of ten copies sent at once each sees the nine others.
2. **A managed rule `replayed-request`**, "Replayed request", High. An Event counts when at least one other was answered, or from the tenth copy on whatever became of the others: whoever drops each connection before the answer looks like a browser, but no browser sends ten. A Detection is recorded when two others were answered (the third request with one signature), at the tenth copy, or when one client sent three such copies of any requests on one route within an hour.
3. **One Incident for each route**, with the network in each Detection. When the app's own code sends Guard's headers again (a retry library, a page that asks every ten seconds), nearly every visitor sends copies: that is one Incident and not thousands. The first Detection of a route is recorded at once; what comes in the minute afterwards is told when it is over, by the clock of the Detector: one Detection for each of the ten networks that sent the most, and one without a network for all others.
4. A copy that is told of here does not count toward `blocked-burst` as well: one attack, one Incident. One that is not, because the client sent too few on one route, does, until the client is told of. What a Containment refused or a Virtual patch decided does not count here.
5. **Console:** the Incident names the route. An Admin can block an Actor, as in an exploit Incident. A note says what helps: a Rule that requires a signed request, under enforce; and that copies from many networks mean that the app sends signed headers again.
6. The replay gets browsers and proxies that send again, and attackers who copy (corpus version 9).

**Decisions (Jev)**

- The slice: first `exploit_false_alarms` 0.58 (confidence 0.53). Looked into and set aside: the eight flagged visits send one comment, `I changed it to foo.__proto__.bar`, which the vulnerable library follows as an attack, words included. What to do about it: `low_severity` 0.50 (**0.43**), with the requirement contradicted that an exploit with words in front opens an Incident the first time. That goes to the owner. Then `replay_few` 0.67 (0.63), over scraping of lists (0.11) and accessibility (0.08).
- How to tell a copy from a browser's: `earlier_answered` 0.74 (0.70), over counting in the API from 8 on (0.17).
- From how many on: `two` 0.47 (**0.38**, weak), over the first copy at medium severity (0.20), three (0.16) and the first copy (0.06).
- When the app's own code sends signed headers again: `one_incident_per_route` 0.70 (0.64), over staying silent where most networks do it (0.19).
- Whoever drops each connection: `copies_too` 0.44 (**0.33**, weak), over telling who dropped it (0.23) and writing it down (0.07).
- When Shield counts: `at_the_end` 0.59 (0.49), over on arrival (0.13).
- What an Admin can do: `actors_and_note` 0.42 (**0.30**, weak), over the note alone (0.22).

After the independent review:

- What an answer is: `carried_out_or_refused_for_good` 0.73 (0.68), over a status below 400 (0.04). It says that a requirement is contradicted, an order answered with a redirect to another page and sent again is told at the third request; a test shows that it is told.
- From how many answered others on, now that answers can get lost on several connections: `keep_two` 0.37 (**0.24**, weak), over six (0.35). For the owner.
- Refused copies and `blocked-burst`: `unless_told` 0.53 (**0.45**), over a second threshold by network (0.21).
- How the rest of an attack is told: `client_clock`, a window for each client and a clock, 0.46 (**0.37**, weak), over one state for each route (0.27). Jev marks as contradicted that 500 copies are shown as about 500. That is so: over a thousand clients on one route their windows push one another out, with what they hold. So the clients are counted as in its choice, and what is to be told is held by the route.

**Honest limits**

- It needs a Shield with this slice. An older one says only "replayed": its Events are judged as before.
- The numbers are remembered in one process. A copy that a load balancer sends to another Shield is `valid` there.
- A request older than 60 seconds is `stale`, whether it is a copy or comes from a visitor whose clock is wrong. Copies sent an hour later open an Incident only through `blocked-burst`.
- One copy of a request opens nothing. It is in the list of requests as Replayed.
- When the answer left the server and got lost on the way, a browser on a connection that it used before sends the request again, and that copy counts. One is not told; three of one client on one route within an hour are, or a third request with one signature: a filter that breaks three connections of a visitor just when the answers arrive opens an Incident. In the replay one visit does.
- Whoever drops each connection before the answer can send nine requests with one signature, and the App may carry out all of them: the tenth is told.
- Without an actor key Shield sends no hash, and a whole network counts as one client: three visitors with one lost answer each within an hour on one route open an Incident.
- An Incident is not opened again for copies from before it was resolved, nor for one more copy of the same client; the count of those is lost.
- Copies toward `blocked-burst` are taken back when their client is told of. Where twenty of a network were refused before that, both Incidents open.
- A redirect that the App writes with `writeHead` alone, on a response without any header set, cannot be read by Shield: a GET, or a POST with 307 or 308, then counts as not answered.
- Over a hundred networks a minute on one route, the ten that are named are roughly those that sent the most.
- An Incident for each route: whoever sends copies to forty routes sets off forty alerts.
- An App that answers past `ServerResponse`, on the socket itself, counts as not having answered: its copies are told from the tenth on.
- Where a signature is required, a 401 with a challenge and a redirect to the same address do not work, because the browser's second request is a replay. That was so before; now README and the guide of Guard say it.

**Result** (baseline of 2026-12-23, corpus version 9)

| Replayed requests | Before | Now |
|---|---|---|
| Found | 75 % (18 of 24), all through `blocked-burst` | 85.7 % (36 of 42): one captured order sent three times more, 60 times, from data centres, or an hour later (`stale`, through `blocked-burst`); three captured orders once each; a cart sent 30 times whose connection is dropped each time |
| Missed | the same order three times more (0 of 6) | one captured order sent once more (0 of 6), by decision |
| Benign flagged | 0 of 1,500 | 1 of 1,921 (0.05 %): the visit whose three answers a filter broke. 420 others are browsers and proxies that send again: after a dropped connection, a 5xx, a 401, a redirect to the same address, or one lost answer |

No other pack changed.

**Cost**

- Shield (`npm run bench`, 40,000 calls each, before and after): a signed request p50 116.5 µs and 114.7, p99 187 and 209; a replayed one p50 146.1 and 147.9, p99 252 and 251. Within the spread of two runs. An entry of the nonce store holds two small numbers more; the store holds 100,000 as before.
- PostgreSQL 16.16 with 400,000 Events: storing a signed request takes as long as before (32 µs), storing a copy 2 µs longer. An Incident with its evidence and Actors is read in 4 ms with 200 copies, and in 0.2 seconds with 100,000 in an hour.

**Acceptance**

- [x] A copy says which one it is and how many others were answered; tested with real connections: broken ones, ten at once, an answer that the App broke off, a 5xx, a 401, 408 and 421, redirects.
- [x] Copies that a browser or a proxy sends by itself open nothing.
- [x] The third request with one signature opens an Incident, under monitor and enforce; so do three copies of one client on one route, and the tenth copy that was never answered.
- [x] One Incident for each route; its Actors can be blocked, a network cannot.
- [x] An attack of 500 copies in a minute is shown as 500, though none comes later; thousands of clients that send copies take a dozen Detections a minute.
- [x] A copy that is told of does not count toward `blocked-burst` as well; those that are not, and an Event of an older Shield, count there as before.
- [x] What was resolved does not open again for copies from before.
- [x] The evidence comes through an index that holds only such copies.
- [x] Independent review, twice.

**Independent review** (2026-12-23), by somebody who had not written the code, each finding with a script that was run again after the corrections. Three high findings, three medium and three low:

1. High: refused copies left `blocked-burst` though nothing else told of them: 24 captured requests to 24 routes, or 40 orders from twenty addresses, opened nothing.
2. High: 500 copies in 55 seconds were shown as 2, because the rest was told with the next copy and none came. The 498 opened a new Incident with one copy 40 minutes later.
3. High: in Chromium a 401 with a challenge, a 408, a 421 and a redirect to the same address make an honest visit send copies that counted. One NTLM sign-in opened a High Incident.
4. After an Admin blocked the attacker, the block itself opened another Incident. A copy that a Virtual patch refused opened two.
5. From a thousand clients on one route on 9,000 Detections a minute were stored.
6. Three changes to the code that no test noticed: evidence of other routes, an answer that broke off, the limit of the numbers.
7. Low: tests that the ticket named and that were not there; an alert for each route; a limit that was not written down.

Then somebody else looked at the corrections. No high finding, three medium and four low:

1. After a POST, a 301, 302 or 303 to its own address is an answer: the browser goes on with a GET. Nine copies of such an order opened nothing.
2. Whoever resolved the Incident within the minute got it again for the copies from before, and once more for a single copy.
3. The clock itself had no test: without it all were green. Nor had the end of the Detector, the erasure of an Organization, and the SLO.
4. A client's first refused copies stayed in `blocked-burst` when it was told of: two alerts for one attack.
5. Low, all corrected or written down above: the heaviest network was not named when a hundred came before it, a write that failed lost a minute, a clock that was set back, networks without an actor key.

**Jev on the final diff:** five of five claims verified (confidence 0.18 to 0.56), nothing contradicted; gate and review say *escalate* for low confidence (composite 0.67 and 0.73, lowest for `detector.ts`, 0.31 safe to apply), and name no defect. The diff was longer than what it takes at once.
