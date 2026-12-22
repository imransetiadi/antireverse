# 34. A client that asks for one object after another

**Status:** built 2026-12-22, D-288.

**Goal:** somebody signs in, changes the number in `/api/orders/5000` and walks on: 5001, 5002, … (OWASP API1:2023, CWE-639). The app refuses, and we say nothing, or call it "Failed sign-in burst" when the refusals are 403. After slice 34 the App hears of it by its name within minutes.

**What to build**

1. **Shield says whether an object is new to the client.** On a route with a parameter, the Event's `request` gets `new_object`: true when this client had not had this answer for this address in the last five minutes, else false. The address is read as the router reads it: decoded, without regard to case or one slash at the end. Which object it was stays in the process: neither the address nor a hash of it is sent.
2. **A managed rule `enumeration`**, "Enumeration", High. It counts, per client and route, different objects that the app refused within five minutes: **30 answered with 403**, or **100 answered with 403, 404 or 410**. Then two questions to the database:
   - at least **half of the client's different objects** on the route were refused (the others were served with 2xx or 3xx; any other answer counts for neither);
   - the route does not refuse everybody. Where at least ten other networks, and at least half of the others, had most of their objects refused, the site has moved or is broken: one Incident in an hour then stands for all of them.
3. **One Incident per network.** Each Detection names its route and how many objects were refused.
4. **One attack, one Incident.** A "Failed sign-in burst" of which at least half is one client's walk is recorded as Enumeration, unless an open Incident says so already; the rest of the burst counts on. Every burst that opened an Incident before still opens one, also when the questions to the database fail.
5. The Console shows the route with each Detection. Actors and networks can be blocked, as for every Incident about a network.

**Why the API cannot do it alone.** Events carry the route template and never the address of the object. Without help from Shield, a page that asks every two seconds for a job that was deleted looks like a walk over 150 objects.

**Why 100 for 404.** Nobody meets 30 different objects of somebody else by accident. A page with 40 pictures whose files are gone does exist, and every visitor's network would open an Incident of its own.

**Decisions (Jev)**

- The slice: `enumeration` 0.64 (confidence 0.60), over a Canary in a cookie or body together with translated pages (0.18), the Canary alone (0.12), and fake accounts, translated pages or scraping (0.01 or less).
- How the API learns of it: `signal_new_object` 0.53 (**0.45**, weak), over a keyed hash of the address (0.23), a count kept by Shield (0.06) and refusals alone (0.02).
- Where it is written: `request_member` 0.88 (0.85), over an entry in `signals` (0.07).
- When it fires: `count_share_and_others` 0.58 (0.51), over a count and the share (0.17), 30 alone (0.12) and 100 alone (0.03).
- 404: a first question had no clear answer ("none" 0.27, the same count 0.26, more for 404 0.25). Asked again with the numbers of ordinary pages: `hundred` 0.53 (**0.44**, weak), over 30 (0.08) and never (0.03).
- The old rule: `old_yields_when_new_fires` 0.66 (0.60), over counting toward the new one only (0.13), 404 only (0.01) and two Incidents (0).
- What an Incident is about: `network` 0.81 (0.77), over network and route (0.11) and route (0.03).
- Severity: `high` 0.76 (0.70), over medium (0.18).
- What many clients cost that walk at the same time: `share_others_ten_seconds` 0.96 (0.95), over a queue (0.01), a memory of "refuses everybody" (0.02) and a line in this ticket (0).

No answer contradicted a requirement. After the review:

- A route that refuses everybody: `ten_then_one_per_route` 0.66 (0.60), over three networks and one Incident an hour (0.24), ten and silence (0.01) and a line here (0).
- An object in another spelling: `normalise_as_router` 0.84 (0.81), over the template with Express's parameters (0.10), cutting numbers as well (0.01) and a line here (0).
- Several clients of one network that walk side by side: `accept_two` 0.56 (**0.47**, weak), over judging few clients together (0.14) and the whole network (0.02). Jev marked its requirement, that people of one office never open a High Incident by one forbidden link each, as contradicted. It is met: no client of such an office has half of the burst (tested).

**Result** (corpus version 4: the four variants from before, three new ones, and 734 sessions that ask for many missing objects)

| Variant | Before | After |
|---|---|---|
| Orders of others, refused, fast | missed | found |
| The same, its own order after each | – | found |
| Notes of others, said to be missing (404), fast | – | found |
| The same, its own note twice after each, never spelled the same | – | found |
| Invoices of others, served, fast | missed | missed |
| Invoices of others, served, slowly | missed | missed |
| Orders of others, from homes, five a client | missed | missed |

16 of 28 attack sessions found (57 %; of the four variants from before one, 25 %). 2 of 3,734 benign sessions flagged (0.06 %, the target is 0.1 %): the crawler on the site whose articles moved, once on each target. The benign ones hold a page with 40 lost pictures, a page that waits for a deleted job, a crawler and visitors on a site whose articles moved, and a partner that reads a list of which every third product is deleted. No other pack changed.

**Cost** (PostgreSQL 16). With 200,000 Events of the App in the hour, the first question of an App takes 0.24 to 0.47 s, the ones after it within ten seconds 0.05 to 0.12 s. 900 clients of one network that reach the threshold together: done in 1.2 s, and another Organization's request waited 0.26 s at most. The page of an Incident about 30,000 objects reads its clients in 0.16 s and its evidence in 0.17 s.

**Independent review (2026-12-22):** twelve findings, all reproduced, eleven confirmed as defects or gaps and fixed test-first or written down above. Three were severe. Walkers hid each other, and three helpers with one request each switched the rule off: now it takes ten networks, and even then one Incident tells. The windows of the new rule pushed those of the older rules out of memory, so that a flood of missing pages hid a password guesser: they have bounds of their own, and a network that floods evicts its own. Each client of a network made the database read the whole network again: 900 clients of one network held the Organization's transactions for 19.5 s. The others: a burst that was half a walk was dropped with the passwords guessed in it; the same object in another spelling was a new one; a client that first got a lot could walk unseen for a minute; an error of a question lost the burst; a burst waited for the walks of other Organizations; five conditions no test covered (now each has one, checked by taking it away). Accepted and written down: two Incidents for clients that walk side by side, checks in front of the route.

**Honest limits**

- A walk that the app **serves** is not found: it is the hole itself, and looks like a partner's export. The replay has two variants that show it.
- A walk spread over many addresses, or slower than 30 objects in five minutes, is not found.
- Several clients of one network that walk side by side open "Failed sign-in burst" first and then Enumeration, when the answer is 403.
- A site that moved or broke still opens Incidents: for up to ten networks that are refused 100 objects each before the route counts as broken, and one an hour after that. The replay's crawler on a moved site is such a one.
- An application that takes more spellings for the same object than the router (`01000` or `1000abc` for `1000`) lets a client hide a walk behind its own object. With 403, "Failed sign-in burst" still opens.
- A check in front of the route (`app.use("/orders", check)`, `router.use("/:id", check)`) that refuses the request is recorded without a route, and so without the mark. A check inside the route (`app.get("/orders/:id", check, …)`) is seen.
- Identifiers in the query string or the body (`/api/order?id=5000`, GraphQL) are not seen: the route has no parameter.
- An app that answers 400, or 200 with an error in the body, is not seen.
- A page that itself asks for 30 things its user may not see opens an Incident, until ten other networks have met the same.
- Shield before this version does not say `new_object`. The rule is silent for it, and the old rule goes on as it did.
- The table of recent objects belongs to one process. Behind several, an object is new to each of them once.

**Acceptance**

- [x] The replay finds a client that walks over refused or missing objects, also when it asks for its own in between or spells it differently, with at most 0.1 % of benign sessions flagged.
- [x] Neither the address of an object nor a hash of it leaves Shield (tested on what is sent).
- [x] Every burst that opened an Incident before still opens one, also when a question to the database fails, and with an older Shield.
- [x] A handful of helpers does not switch the rule off, and a route that refuses everybody opens one Incident an hour.
- [x] A flood of missing pages does not push the windows of other rules out of the Detector's memory.

**For later:** a walk that the app serves (scraping), identifiers in the query string, slower walks.
