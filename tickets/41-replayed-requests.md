# 41. A copy of a signed request is told

**Status:** in work, D-295.

**Goal:** a customer hears that somebody sends a signed request again. Guard signs each request with a number that is used once. Shield recognises a second request with the same signature, and where a Rule requires a signature under enforce it refuses it. But nobody is told: 20 refusals of one network in 5 minutes open an Incident (`blocked-burst`), and in monitor, the default, the app carries the order out again and nothing opens at all. In the detection replay (ticket 33) the same order sent three times more is found 0 times of 6.

**Why not every copy.** An honest browser sends a request again by itself. Measured on 2026-12-23 with Chromium against a server that reads the request and then drops the connection:

| Open connections | Copies of one signed POST, the first one included | When |
|---|---|---|
| 1 | 2 | At once, and as long after as the server took to drop the connection |
| 2 | 3 | |
| 4 | 5 | |
| 6, the most to one host | 7 | |
| any, and the answer had begun | 1 | |

A proxy (nginx, Envoy) does the same after a broken connection or a timeout, and after a 5xx where so set. So a number of copies says little. But none of them sends a request again once it has an answer, and whoever copied a request does.

**What to build**

1. **Shield** remembers with each number how many requests came with it, and how many of them it had answered with a status below 500 or was still answering. The Event of a replayed request says both: `signature.copy` (2 is the first copy) and `signature.others_answered`. It is counted when the response of the copy closes: by then the end of an older connection has been noticed too, and of ten copies sent at once each sees the nine others.
2. **A managed rule `replayed-request`**, "Replayed request", High. An Event counts when at least one other was answered, or from the tenth copy on whatever became of the others: whoever drops each connection before the answer looks like a browser, but no browser sends ten. A Detection is recorded when two others were answered (the third request with one signature), at the tenth copy, or when one client sent three such copies of any requests on one route within an hour.
3. **One Incident for each route**, with the network in each Detection. When the app's own code sends Guard's headers again (a retry library, a page that asks every ten seconds), nearly every visitor sends copies: that is one Incident and not thousands. One client gets a Detection a minute at most.
4. A copy that counts here no longer counts toward `blocked-burst`: one attack, one Incident.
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

**Honest limits**

- It needs a Shield with this slice. An older one says only "replayed": its Events are judged as before.
- The numbers are remembered in one process. A copy that a load balancer sends to another Shield is `valid` there.
- A request older than 60 seconds is `stale`, whether it is a copy or comes from a visitor whose clock is wrong. Copies sent an hour later open an Incident only through `blocked-burst`.
- One copy of a request opens nothing. It is in the list of requests as Replayed.
- When the answer left the server and got lost on the way, a browser on a connection that it used before sends the request again, and that copy counts. One is not told; three of one client on one route within an hour are, or a third copy of one request.

**Result** (baseline of 2026-12-23, corpus version 9)

| Replayed requests | Before | Now |
|---|---|---|
| Found | 75 % (18 of 24), all through `blocked-burst` | 85.7 % (36 of 42): one captured order sent three times more, 60 times, from data centres, or an hour later (`stale`, through `blocked-burst`); three captured orders once each; a cart sent 30 times whose connection is dropped each time |
| Missed | the same order three times more (0 of 6) | one captured order sent once more (0 of 6), by decision |
| Benign flagged | 0 | 0 of 1,800, 300 of them browsers and proxies that send again after a dropped connection or a 5xx |

No other pack changed.

**Cost**

- Shield (`npm run bench`, 40,000 calls each, before and after): a signed request p50 116.5 µs and 114.7, p99 187 and 209; a replayed one p50 146.1 and 147.9, p99 252 and 251. Within the spread of two runs. An entry of the nonce store holds two small numbers more; the store holds 100,000 as before.
- PostgreSQL 16.16 with 400,000 Events: storing a signed request takes as long as before (32 µs), storing a copy 2 µs longer. An Incident with its evidence and Actors is read in 4 ms with 200 copies, and in 0.2 seconds with 100,000 in an hour.

**Acceptance**

- [x] A copy says which one it is and how many others were answered; tested with real connections: broken ones, ten at once, an answer that was cut off, a 5xx.
- [x] Copies that a browser or a proxy sends by itself open nothing.
- [x] The third request with one signature opens an Incident, under monitor and enforce; so do three copies of one client on one route, and the tenth copy that was never answered.
- [x] One Incident for each route; its Actors can be blocked, a network cannot.
- [x] A copy that counts does not open `blocked-burst` as well; an Event of an older Shield does as before.
- [x] The evidence comes through an index that holds only such copies.
- [ ] Independent review.
