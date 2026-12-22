# 37. A client that copies the catalogue

**Status:** built 2026-12-22, D-291.

**Goal:** somebody reads every product, one after another, and sells the list (OWASP OAT-011). The application answers each request with 200, nothing looks wrong, and we say nothing. After slice 37 the App hears of a client that reads far more than its visitors do.

**What to build**

1. **A managed rule `scraping`**, "Scraping", High. It counts, per client and route, the different objects that the App gave (GET, 2xx) within an hour.
2. **Shield says which objects are the same**, and not which they are. Beside `new_object` (slice 34) goes `object_tag`: 16 bits of the hash that Shield makes for its own table anyway, now keyed with a secret drawn from the customer's actor key. The client is part of the hash. So the same client and object give the same tag in every process, two clients never the same for one object except by chance, and Airverse, which never has the key, can tell no object from it. Without an actor key each process has tags of its own.
3. **Far more than usual.** From 300 objects on, the API asks the Events what is usual on the route: every network stands for its busiest client in its busiest hour, and usual is what half of the networks stay under. The rule fires at **a hundred times** that, never below 300, and always from 10,000 on.
   - It looks at Events older than an hour (the newest 50,000 of the route, at most seven days back), so that a running attack does not set its own measure. Where those 50,000 are less than an hour, what a client got in them is scaled up to one.
   - It takes twenty networks. With fewer there, all until now are taken; with fewer than twenty of those as well, it takes 3,000 objects, and more where the few that came before got a lot.
   - Nobody is left out: who wants to raise the measure needs half of the networks, and a route where everybody reads much goes quiet by itself.
4. **No Incident for known readers:** a network that lies wholly within the published ranges of Google's and Bing's crawlers (a dated file, renewed by a script), and a network that overlaps an entry of the customer's allowlist.
5. **One Incident per network.** Each Detection names its route and the number of objects, at most one in ten minutes for a client and route.
6. The Console says what to do: allow the reader, or block it.

**Decisions (Jev)**

- The slice: `scraping_rule` 0.37 (**0.29**, weak), over fake accounts (0.23), replays with slow scanners (0.17) and the false alarms about exploits (0.17).
- What fires: `count_and_yesterday` 0.61 (0.54), over the count alone (0.12), a comparison with others at the same time (0.04) and the App as a whole (0.03).
- Known readers: `published_and_allowlist` 0.64 (0.58), over the allowlist alone (0.22). Jev marked "nobody can claim to be a search engine by what he sends" as contradicted. We disagree: the network comes from the connection, not from the request. It holds as far as the customer's `trust proxy` setting is right, as for every rule about a network.
- Severity: `high` 0.61 (0.53), over medium (0.27).
- "Usual", first: `ten_times_p95_few_1000` 0.51 (**0.43**, weak), ten times what 95 % of the other clients stay under. The review broke it (below).
- "Usual", after the review: `hundred_times_median` 0.33 (**0.20**) against 0.30 for the same 95 % capped at ten times the median; asked again with a simulation of both, 0.49 (**0.39**, weak) against 0.34. Taken: the pick, which is also the simpler one. It finds less on a route where everybody reads about the same, such as a dashboard (2,960 objects instead of 400).
- With fewer than twenty networks: `three_thousand` 0.36 (**0.23**, weak) over 1,000 (0.26) and silence (0.11). A film with sound in pieces of its own is 1,200 objects an hour.
- Which objects are different: `tag_per_client` 0.69 (0.64), over a memory of an hour in Shield (0.07), a number counted in Shield (0.03) and saying so in the texts (0.01). It goes a step beyond D-288, which sent nothing about the object at all; no Shield with either has been released.

**Why not a fixed number.** A visitor of a map, a picture list or a film gets hundreds of objects an hour from one route. A visitor of a shop gets three.

**Honest limits**

- A scraper that spreads over many addresses stays below 300 with each. Published attacks do: about 31 requests for each address in one of 15.5 million requests. This rule does not find them.
- List pages (`/products?page=7`) and other identifiers in the query string or the body are not counted: the route has no parameter.
- Fewer than 300 objects an hour are never told of.
- In an App or on a route that hardly anybody uses, it takes 3,000. On a route where half of the networks get 100 objects an hour, 10,000.
- Every /64 of an IPv6 network is a client. Somebody who has a whole /48 can spread over it like over many addresses.
- On a route with more than 50,000 objects an hour the measure is scaled up from a shorter time. Visitors who read a little and leave then seem to read more, and it takes more to be told of.
- Without the same actor key on all servers, one object is another in each process, and a page that refreshes counts again.
- Two objects of a client share a tag by chance (one in 65,536): of 3,000 about 70 are not counted.
- A partner, a job of the customer's own, or a crawler that is not Google's or Bing's opens an Incident until its network is on the allowlist.
- Many people behind one address count as one client.
- Shield before slice 34 does not say `new_object`: the rule is silent for it.
- The allowlist holds addresses, an Event only the network (/24 or /48): one allowed address keeps the rule silent for its whole network.

**Result** (baseline of 2026-12-22, corpus version 7)

| Scraping | Before | Now |
|---|---|---|
| Found | 0 of 12, no rule | 33.3 % (6 of 18): every product read fast (3 of 3) and slowly (3 of 3) |
| Missed | | where nobody was before (0 of 3, 600 products); list pages (0 of 3); spread over homes (0 of 3); a published attack from 500,000 homes, ten seconds of it (0 of 3) |
| Benign flagged | not measured | 1 of 3,095 (0.03 %): a partner's export of an old list, on the App whose owner allowed no partner |

The target of 0.1 % is met, the one of 95 % is far. The new benign traffic: visitors of a map (up to more than 1,000 pieces), viewers of a film (1,200 pieces), a screen on a wall that asks for the same forty products every six minutes for eight hours, partners, and Google's crawler. No other pack changed.

**Cost.** Shield makes no hash more than before. In the API, counting is a number in memory for each object of a client and route within the hour, 10,000 clients of an Organization at most. What is usual is read once in ten minutes for a route, only after a client got 300 objects: 350 to 450 ms on PostgreSQL 16 with 200,000 Events on one route, 220 to 270 ms with 1,000,000 on five (at most 50,000 are read), about 340 ms on PGlite, where nothing else runs meanwhile. The first version of the index was on an expression of the payload. Row-level security keeps PostgreSQL from using one, and the same read took 2.1 seconds; so the route stands in a column, `given_route`.

**Independent review (2026-12-22):** four high findings, three medium, four low, all reproduced. The high ones, and what became of them:

1. On a route with much traffic honest clients were told of, 500 of 500, because an hour was compared with the two minutes that the newest 50,000 Events covered. Now the Events of the route alone are read, and a shorter time is scaled up.
2. "Different" objects were not: after five minutes, or in another process, the same one counted again. Now the tag says so.
3. On a route where everybody reads more than 1,000 an hour, everybody was told of, for ever, because those told of were left out of the comparison. Now nobody is.
4. Three addresses raised the measure step by step and took 96,210 objects unseen. Now it takes half of the networks.

Also fixed: a slow scraper was pushed out of memory by ordinary visitors (now those who got little give way first, and ten times as many fit); a raised threshold stuck to a client for days; the shared read held a connection for each client that waited (now one); staging Events hid production; ten hours that a Shield delivered at once counted as one. Of the reviewer's 36 deliberate faults in the code 16 went unnoticed by the tests of this file.
