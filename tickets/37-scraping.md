# 37. A client that copies the catalogue

**Status:** built 2026-12-22, D-291.

**Goal:** somebody reads every product, one after another, and sells the list (OWASP OAT-011). The application answers each request with 200, nothing looks wrong, and we say nothing. After slice 37 the App hears of a client that reads far more than its visitors do.

**What to build**

1. **A managed rule `scraping`**, "Scraping", High. It counts, per client and route, the different objects that the App gave (GET, 2xx, `new_object` of slice 34) within an hour. Shield does not change.
2. **Far more than usual.** From 300 objects on, the API asks the Events how much the other clients of that route read. The rule fires at **ten times** what 95 % of them stayed under in their busiest hour, and never below 300.
   - The comparison is with Events older than an hour (the newest 50,000 of the App, at most seven days back), so that a running attack does not set its own measure.
   - It takes twenty other clients. With fewer there, the others of the last hour are taken; with fewer than twenty of those as well, it takes 1,000 objects, and more where the few that came before got a lot.
   - The client that got the most is never the measure ("95 %" of twenty would be just that one): an address that stops at 290 objects does not raise the bar for the next. Two of them do, with fewer than sixty clients.
   - Left out of the comparison: the client itself, networks already told of, search crawlers and the allowlist.
3. **No Incident for known readers:** a network that lies wholly within the published ranges of Google's and Bing's crawlers (a dated file, renewed by a script), and a network that overlaps an entry of the customer's allowlist.
4. **One Incident per network.** Each Detection names its route and the number of objects, at most one in ten minutes for a client and route.
5. The Console says what to do: allow the reader, or block it.

**Decisions (Jev)**

- The slice: `scraping_rule` 0.37 (**0.29**, weak), over fake accounts (0.23), replays with slow scanners (0.17) and the false alarms about exploits (0.17).
- What fires: `count_and_yesterday` 0.61 (0.54), over the count alone (0.12), a comparison with others at the same time (0.04) and the App as a whole (0.03).
- Known readers: `published_and_allowlist` 0.64 (0.58), over the allowlist alone (0.22). Jev marked "nobody can claim to be a search engine by what he sends" as contradicted. We disagree: the network comes from the connection, not from the request. It holds as far as the customer's `trust proxy` setting is right, as for every rule about a network.
- Severity: `high` 0.61 (0.53), over medium (0.27).
- "Usual": `ten_times_p95_few_1000` 0.51 (**0.43**, weak), over ten times the median (0.04), 300 with nobody to compare with (0.08) and silence there (0.10).
- How many others it takes: `twenty` 0.66 (0.59), over ten (0.07) and three (0.02), which was the first choice. The first replay with three flagged an honest visitor of a map who was compared with four others. In a simulation 4.5 % of such visitors are flagged next to three others, 0.5 % next to ten, 0.12 % next to twenty and 0.03 % next to a hundred. Jev did not mark the requirement "well under 0.1 %" as contradicted; at twenty it is not quite met.

**Why not a fixed number.** A visitor of a map, a picture list or a film gets hundreds of objects an hour from one route. A visitor of a shop gets three.

**Honest limits**

- A scraper that spreads over many addresses stays below 300 with each. Published attacks do: about 31 requests for each address in one of 15.5 million requests. This rule does not find them.
- List pages (`/products?page=7`) and other identifiers in the query string or the body are not counted: the route has no parameter.
- Fewer than 300 objects an hour are never told of.
- In an App or on a route that hardly anybody uses, it takes 1,000.
- A partner, a job of the customer's own, or a crawler that is not Google's or Bing's opens an Incident until its network is on the allowlist.
- Many people behind one address count as one client.
- Shield before slice 34 does not say `new_object`: the rule is silent for it.
- The allowlist holds addresses, an Event only the network (/24 or /48): one allowed address keeps the rule silent for its whole network.
- Of a visitor of a map or a film with nobody before them, 1.2 % get more than 1,000 pieces in the simulation and would be told of.

**Result** (baseline of 2026-12-22, corpus version 7)

| Scraping | Before | Now |
|---|---|---|
| Found | 0 of 12, no rule | 33.3 % (6 of 18): every product read fast (3 of 3) and slowly (3 of 3) |
| Missed | | where nobody was before (0 of 3, 500 products); list pages (0 of 3); spread over homes (0 of 3); a published attack from 500,000 homes, ten seconds of it (0 of 3) |
| Benign flagged | not measured | 4 of 3,093 (0.13 %): the crawler of a search engine that publishes no addresses (2), and a partner's export twice, on the App whose owner allowed no partner |

The target of 0.1 % is missed by one session. On the App that has its partners on the never block list, neither is flagged. The new benign traffic: visitors of a map and of a film, partners, and Google's crawler. No other pack changed.

**Cost.** Counting is a number in memory per client and route. What is usual is read once in ten minutes for an App, only after a client got 300 objects: 230 to 280 ms on PostgreSQL 16 with 200,000 and with 1,000,000 Events (at most 50,000 are read), about 350 ms on PGlite, where nothing else runs meanwhile. The question of the next client takes 2 to 4 ms.
