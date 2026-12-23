# 37. A client that copies the catalogue

**Status:** built 2026-12-22, D-291.

**Goal:** somebody reads every product, one after another, and sells the list (OWASP OAT-011). The application answers each request with 200, nothing looks wrong, and we say nothing. After slice 37 the App hears of a client that reads far more than its visitors do.

**What to build**

1. **A managed rule `scraping`**, "Scraping", High. It counts, per client and route, the different objects that the App gave (GET, 2xx) within an hour.
2. **Shield says which objects are the same**, and not which they are. Beside `new_object` (slice 34) goes `object_tag`: 16 bits of the hash that Shield makes for its own table anyway, now keyed with a secret drawn from the customer's actor key. The client and the status of the answer are part of the hash. So the same client and object give the same tag in every process, two clients never the same for one object except by chance, and Airverse, which never has the key, can tell no object from it. Without an actor key there is no tag, and the rule is silent: Airverse knows no client then, and a tag would tell the visits of one from those of another.
3. **Far more than usual.** From 300 objects on, the API asks what others got on the route: every network stands for its busiest client in its busiest hour, and what counts is the network with the fifth most, or on a large route the one at 5 % from the top. The rule fires at **ten times** that, never below 300, and always from 10,000 on.
   - What the networks got stands in a table of its own, `route_reads`: one number for a network, route and hour of the clock, the most that one of its clients had got within an hour. The Detector writes it from what it counts anyway, with the first object that comes a minute later. **It does not matter how often anybody asks**: one address is one row an hour, and pushes nobody out.
   - It looks a week back, and not at the last one to two hours, so that a running attack does not set its own measure.
   - It takes a hundred networks. With fewer it takes 3,000 objects, and more where five of the few got a lot.
   - Those told of are not left out. So a route where some read much goes quiet by itself, once five networks did or 5 %. Fewer than that cannot raise the measure, and on a route that a hundred networks use somebody who wants to lower it needs nineteen networks for each that reads much.
   - **Ten new networks an hour.** A release may get 320 objects for everybody where nobody got any before. Until 5 % of the week's networks did, ten networks an hour are told of for the route and no more. Networks that were told of within a day before are not new, and who got 10,000 objects is told of in any case.
4. **No Incident for known readers:** a network that lies wholly within the published ranges of Google's and Bing's crawlers (a dated file, renewed by a script), and a network that overlaps an entry of the customer's allowlist.
5. **One Incident per network.** Each Detection names its route and the number of objects, at most one in ten minutes for a client and route.
6. The Console says what to do: allow the reader, or block it.

**Decisions (Jev)**

- The slice: `scraping_rule` 0.37 (**0.29**, weak), over fake accounts (0.23), replays with slow scanners (0.17) and the false alarms about exploits (0.17).
- What fires: `count_and_yesterday` 0.61 (0.54), over the count alone (0.12), a comparison with others at the same time (0.04) and the App as a whole (0.03).
- Known readers: `published_and_allowlist` 0.64 (0.58), over the allowlist alone (0.22). Jev marked "nobody can claim to be a search engine by what he sends" as contradicted. We disagree: the network comes from the connection, not from the request. It holds as far as the customer's `trust proxy` setting is right, as for every rule about a network.
- Severity: `high` 0.61 (0.53), over medium (0.27).
- "Usual", first: `ten_times_p95_few_1000` 0.51 (**0.43**, weak), ten times what 95 % of the other clients stay under. The review broke it (below).
- "Usual", after the first review: `hundred_times_median` 0.49 (**0.39**, weak; first asked 0.33 at 0.20). The second review broke that too.
- "Usual", after the second review, with a simulation of four measures over six kinds of routes: `five_networks_from_hundred` 0.76 (0.72), over the same from twenty networks on (0.07), the median (0.03), and 3,000 everywhere, compared with nobody (0.01).
- For a quiet route, 3,000 objects: `three_thousand` 0.36 (**0.23**, weak) over 1,000 (0.26) and silence (0.11). A film with sound in pieces of its own is 1,200 objects an hour.
- Where the measure is read, after the third review: `table_per_network_hour` 0.93 (0.92), over repairs of the read from the Events (0.02), the memory alone (0.01) and 3,000 everywhere (0).
- A new page that gets a lot for everybody: `ten_networks_an_hour` 0.37 (**0.24**, weak; "none of these" had as much), over a comparison with the last minutes too (0.05), in which scrapers side by side hide each other, and saying so in the texts (0.03). We took it: the rule for refused objects (D-288) does the same, it is one query, and what it risks is written below. After the fourth review `first_told_and_none_from_10000` 0.90 (0.88), over the cap as it was (0) and none (0); and for how long it takes, `document_nine_hours` 0.51 (**0.41**, weak), over a second measure for the last day (0.22) and five networks instead of ten (0.03).
- Without an actor key: `no_tag` 0.65 (0.58), over a tag made of network and object (0.24).
- Which objects are different: `tag_per_client` 0.69 (0.64), over a memory of an hour in Shield (0.07), a number counted in Shield (0.03) and saying so in the texts (0.01). It goes a step beyond D-288, which sent nothing about the object at all; no Shield with either has been released.

**Why not a fixed number.** A visitor of a map, a picture list or a film gets hundreds of objects an hour from one route. A visitor of a shop gets three.

**Honest limits**

- A scraper that spreads over many addresses stays below 300 with each. Published attacks do: about 31 requests for each address in one of 15.5 million requests. This rule does not find them.
- List pages (`/products?page=7`) and other identifiers in the query string or the body are not counted: the route has no parameter.
- Fewer than 300 objects an hour are never told of.
- On a route that fewer than a hundred networks used in the last week, it takes 3,000; those of the last one to two hours do not count yet. A small shop, or a business application with thirty customers, is told of a client that copies everything only if there is that much to copy.
- Where a few networks read a lot and more than 95 % read little, those few are told of, once each, until five of them have been there or 5 %. A partner, for example.
- Five networks that got 1,000 objects each make 10,000 the number for the next week. Whoever has five networks can also spread over them.
- Every /64 of an IPv6 network is a client. Somebody who has a whole /48 can spread over it like over many addresses.
- Whoever lets ten new networks be told of has an hour on that route in which no other is, up to 10,000 objects. The customer sees the ten. For another hour it takes ten others.
- After a release that gets a lot for everybody, up to ten networks an hour are told of that did nothing wrong. It ends when 5 % of the week's networks got as much: after about two hours where the same networks come back every day, after about nine where most are new, some ninety Incidents.
- The step at a hundred networks is a sharp one: on a route that 99 used, four of which got 1,200 objects, nobody is told of; with one more visitor the four are.
- A restart of the API forgets what it counted: at most the current hour of each client. What the networks got before stays, but for what a crash or a failed write takes with it: about a minute, or on a route that nobody uses for hours what came last.
- Of more than 10,000 clients of an Organization at once the lightest are forgotten, and their networks may stand in the table with less than they got.
- Servers with different actor keys count the same object as another one.
- Two objects of a client share a tag by chance (one in 65,536): of 3,000 about 70 are not counted, of 10,000 about 740.
- A server whose clock is more than an hour behind the others' is not counted beside them.
- A partner, a job of the customer's own, or a crawler that is not Google's or Bing's opens an Incident until its network is on the allowlist.
- The allowlist holds addresses, an Event only the network (/24 or /48): one allowed address keeps the rule silent for its whole network.
- Many people behind one address count as one client.
- A Shield before slice 37 sends no tag: the rule is silent for it.

**Result** (baseline of 2026-12-22, corpus version 7)

| Scraping | Before | Now |
|---|---|---|
| Found | 0 of 12, no rule | 28.5 % (6 of 21): every product read fast (3 of 3) and slowly (3 of 3), on a shop with 120 visitors |
| Missed | | the same on a shop with forty visitors and where nobody was before (600 products are fewer than 3,000); list pages; spread over homes; a published attack from 500,000 homes, ten seconds of it (0 of 3 each) |
| Benign flagged | not measured | 1 of 3,307 (0.03 %): a partner's export of an old list, on the App whose owner allowed no partner |

The 120 visitors come within an hour that ends two and a half hours before the attack. With one and a half, as at first, 1 of 3 fast ones is found instead of 3: fewer than a hundred networks are old enough then.

The target of 0.1 % is met, the one of 95 % is far. The new benign traffic: visitors of a map (some with more than 1,000 pieces), viewers of a film (1,200 pieces) and ten times as many who open it and leave, a screen on a wall that asks for the same forty products every six minutes for eight hours, partners, and Google's crawler. No other pack changed.

**Cost.** Shield makes no hash more than before. In the API, counting is a number in memory for each object of a client and route within the hour, about 30 bytes: at most 1,000,000 of them for an Organization and 3,000,000 in all. Once a minute it writes the numbers of the networks that came: 130 to 290 ms for 5,000 of them, on PostgreSQL 16 and on PGlite, about 400 bytes each with the indexes, kept for seven days. Other transactions of the same Organization wait for it as they do for each other. What is usual is read once in ten minutes for a route, only after a client got 300 objects: 50 to 70 ms with 1,000,000 rows on three routes (at most 50,000 are read; 145 ms the first time).

Two things about PostgreSQL that cost time here. Under row-level security it uses no index for a condition on an expression of the payload (2.1 seconds for the read), which led to a column on `events` first and to the table in the end. And an index on `hour` alone, meant for the clean-up, would have served the read as well: PostgreSQL would have gone through the newest rows of all Organizations to find those of one route. The clean-up has an index over an expression instead, and a test looks at the plan as the user that requests run as.

**Independent reviews (2026-12-22):** four, all by somebody who had not written the code. The first had four high findings, three medium and four low; the second, of the corrections, two high, three medium and seven low; the third one high, four medium and two low; the fourth, of the table, no high one, two medium and five low; all reproduced. Six of the seven high ones were about the comparison:

1. On a route with much traffic honest clients were told of, 500 of 500, because an hour was compared with the two minutes that the newest 50,000 Events covered. The repair read the Events of the route alone and scaled a short time up; it went with the seventh.
2. "Different" objects were not: after five minutes, or in another process, the same one counted again. Now the tag says so.
3. On a route where everybody reads more than 1,000 an hour, everybody was told of, for ever, because those told of were left out of the comparison. Now nobody is.
4. Three addresses raised the measure step by step and took 96,210 objects unseen.
5. The median, taken against that, told of 40 of 40 who watched where 60 only looked, and 31 networks with one request each made it tell of 30 honest visitors of a map.
6. On a quiet route one address became its own measure and took 9,900 an hour unseen.

7. One address that asked for the same 299 objects every five minutes filled the 50,000 Events that were read within 14 hours, and was the only network in sight. Then somebody took 10,400 new products in four hours, and nobody was told.

The fifth of the networks, from a hundred on, answers the fourth to the sixth. The table answers the last, and with it three of the third review's others: on a route with 1,700 Events a second 40 of 40 honest viewers were told of, because the 50,000 were half a minute; a hundred helper networks and a polling address shrank the week to hours; and PostgreSQL read 660,000 rows. The fourth was the new page that gets 320 objects for everybody: 280 of 480 were told of, now ten an hour.

Also fixed: a slow scraper was pushed out of memory by ordinary visitors; a raised threshold stuck to a client for days; the shared read held a connection for each client that waited, and read the whole week of a route when PostgreSQL expected little; staging Events hid production; ten hours that a Shield delivered at once counted as one; without an actor key the tags told the visits of one client from another's; what is remembered had no bound by size.

The fourth review found that ten decoys which go on hid everybody else for ever, and that the time after a release is about nine hours and not two; both above. It wrote the same rows from two processes, purged an Organization under constant writes, read 1,200,000 rows with stale, missing and fresh statistics, and tried to reach another Organization's rows: all in order. Eleven of its fourteen changes to the code passed the tests; those that matter fail them now.

**Jev on the diff** (after the fourth review): gate `escalate`, composite 0.76, lowest safe to apply 0.51 (`detector.ts`); review `review`, composite 0.79, safe to apply 0.67, with a part of the context cut off. Its reason is its own low confidence; it named no defect. All five claims verified: one row for an address, route and hour (0.73); decoys that go on hide nobody an hour later (0.72); four networks cannot raise the measure (0.94); at most 50,000 rows through the primary key (0.67); a stop waits for what is to be written (0.56).
