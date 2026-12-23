# 40. Accounts made in bulk

**Status:** built 2026-12-23, D-294.

**Goal:** somebody makes two hundred accounts in ten minutes, to use free trials and coupons or to sell them (OWASP OAT-019). The application answers each with 201, nothing looks wrong, and we say nothing. After slice 40 the App's owner hears of it: of one network that makes many accounts, and of many networks that make one each.

**What to build**

1. **A managed rule `fake-accounts`**, "Fake accounts". An account is made when the App answers a POST to a route with a common name for it (`register`, `signup`, `accounts`, `users`, `account/create` and the like) with 2xx or 3xx.
2. **One network:** at least 50 accounts within an hour (Medium). On a route that a hundred networks or more used in the last week, ten times what the fifth of them made in its busiest hour, never below 50, never more than there were networks, and always from 1,000 on. The Incident is about the network: it can be blocked.
3. **Many networks:** at least 100 different ones within an hour, each of which made an account and asked the App for nothing else in the hour before or the minute after (High). That is judged 75 seconds after its last account arrived. At least half of the networks that made an account, and three times as many as in the same span one, two, three, six, twelve, 24 and 168 hours earlier. A time that was told of does not count as usual within the day, and does after it. The Incident is about the route: a block of one of them stops nothing.
4. **Not told of:** a network that overlaps an entry of the customer's never block list.
5. **Everything is read from the stored Events**, through a small index that holds only those that made an account. The Detector remembers when to ask, and nothing else: with an account, then after 10, 20, 40 and 60 seconds while more come, and once when the last can be judged. A clock of its own asks when nobody comes any more.
6. The Console says what to do in each case.

**Why "asked for nothing else".** People open a page, mistype, and look around afterwards; a script sends the form. So a sale or an advertisement with hundreds of newcomers stays quiet, and an attack from as many homes does not. 79 % of the fake accounts that researchers bought from 27 sellers were made from an address of their own (Thomas et al., USENIX Security 2013), so counting for each address alone would not see them.

**Decisions (Jev)**

- The slice: `fake_accounts` 0.61 (confidence 0.56), over a slow scanner (0.16), false alarms about exploits (0.10) and short replays (0.07).
- The method: `network_and_silent_networks` 0.82 (0.79), over one network alone (0.01), all networks that make accounts (0) and their part of all visitors (0.01).
- One network, from: `n50` 0.48 (**0.39**, weak), over 30 (0.15) and 100 (0.10). Jev marked "a class that signs up from one address opens no Incident" as contradicted. We disagree: a class is 25 to 35 people.
- Many networks, from: `n100` 0.30 (**0.18**, weak), over 200 (0.14), 50 and 30 (0.13 each). Jev marked "an attack of 134 homes in ten minutes is found" as contradicted. We disagree: 134 are more than 100. It is also what the rule for refused sign-ins takes.
- One rule: `one_rule` 0.53 (**0.41**, weak), over two rules (0.42).
- Severity: `high_wave_medium_network` 0.56 (0.47), over High (0.23) and Medium (0.15) for both.
- Where it is counted: `partial_index` 0.93 (0.92), over the table that `scraping` writes (0.04), the memory (0) and no index (0).
- After the review, what is far more than usual: `cap_by_networks` 0.46 (**0.37**, weak), over a comparison from a thousand networks on (0.23), three times instead of ten (0.02) and saying so in the texts (0.05).
- An App that would be told of every hour for ever: `yesterday_counts` 0.76 (0.71), over "usual when its Incident is resolved" (0.03), which would make whoever stopped an attack blind to the next.
- When to ask: `ask_by_time` 0.42 (**0.30**, weak), over a lower count in memory (0.34). Jev marked "140 homes shared between two processes open an Incident" as contradicted. We disagree: every question counts in the database, and a test shows it.

**Honest limits**

- A script that opens another page of the App first, or follows a redirect to one, looks like a person: from many addresses it is not told of. That is the price of silence about real newcomers.
- An App that serves its pages from elsewhere and whose newcomers send only the form is told of a launch, for its first day: a hundred newcomers within an hour who ask for nothing else in the minute after look like the attack. The Incident says so, and what to look at. For the same reason an attack that goes on for more than a day is told of for the first one; later only one of three times the size.
- Fewer than 50 accounts of one network within an hour are never told of. From many homes it takes 100 within an hour: 40 an hour for days stay unseen.
- An attack that is smaller than the real newcomers of the same time is not told of (at least half must have asked for nothing else).
- Only routes with a common name in their last part count. `/api/join` or a GraphQL call does not.
- An import of users, an administrator who creates many, and a conference or a school behind one address with 50 newcomers or more open an Incident until the network is on the never block list. The benign traffic below holds the import; the conference is not in it, and we know that it would be told of.
- The App's answer decides: accounts that wait for a confirmed address count as made, and an App that answers 200 to a refused form counts each as an account.
- A network is a /24 or a /48. Homes that share one count together, and one allowed address keeps the rule silent for its whole network.
- At most ten networks are told of with one question; the others follow with the next, ten seconds to a minute later.
- Of the requests that a network sent around its accounts, and that had arrived by the time it is judged, the newest 200 are looked at.
- A restart of the API within 75 seconds after the last account forgets that they are to be judged. The next account on the route brings them up again, when it comes within the hour; if none does, many networks are not told of.
- Two servers whose clocks differ by more than five minutes make a page look as if it belonged to another visit; a page that Shield delivers more than 75 seconds after the account does too.
- On a route that a hundred to a thousand networks use in a week, whoever has 5 % of them can raise the number for one network to as many as there are.
- After an erasure or the end of the retention there is less to compare with, and the rule is quicker to fire.

**Result** (baseline of 2026-12-23, corpus version 8)

| Fake accounts | Before | Now |
|---|---|---|
| Found | 0 of 15, no rule | 70 % (21 of 30): one address fast, data centres, homes with one or two each, twenty minutes at the pace of a published case (80,000 in a week), homes among 100 real newcomers |
| Missed | | 40 from one address in half an hour, as in a published case; homes at 40 an hour; homes that open a page first (0 of 3 each) |
| Benign flagged | not measured | 1 of 4,262 (0.03 %): an import of 200 users, on the App whose owner allowed no partner |

The new benign traffic, on each target: a class of 30 behind one address, 300 newcomers of a sale and 300 of an advertisement that leads straight to the form, each within ten minutes, and an import. No other pack changed.

**Sources of the corpus:** Thomas et al., *Trafficking Fraudulent Accounts*, USENIX Security 2013 (79 % of 121,027 bought accounts from an address of their own; the ten most used /24 networks made 3 %); Pathak, thesis, 2014 (40 accounts from one address in half an hour); Castle, blog (80,000 sign-ups in under a week, very few for each address). What they do not give is marked "own choice" with each attack.

**Cost** on PostgreSQL 16.16 with 400,000 Events, 100,000 of them of the App and 2 % of those sign-ups. The index holds only the Events that made an account: storing one of those takes 7 µs longer (54 instead of 47), storing any other as long as before. A question takes 2 to 4 ms on an ordinary day and 15 to 20 ms with 200 accounts in ten minutes, and 20 to 30 when one of the networks was refused 120,000 times in the hour. With 10,000 homes in one minute 0.3 seconds, and 2 if 10,000 came at each of the seven times it compares with. The reviewer measured 1 second for 10,000 homes with a hundred entries on the never block list, and 0.45 for a route beside another with 600,000 accounts a week. Other transactions of the Organization wait for a question.

**Independent review** (2026-12-23), by somebody who had not written the code: two high findings, five medium and three low, each with a script. Its scripts were run again after the corrections.

1. High: honest newcomers of an advertisement opened an Incident, because they were judged before they had their minute. Now they are judged when it is over.
2. High: what was left after a question was lost when nobody came any more: 10 of 15 networks were told of, and 140 homes on a quiet App were not. Now the Detector has a clock.
3. Five networks with 49 accounts each let another make 489 an hour unseen. Now 100.
4. An App whose newcomers send only the form was told of in 72 of 72 hours. Now in the first 24.
5. Servers whose clocks are three minutes apart made everybody look as if he had asked for nothing else. Now five minutes are borne.
6. The number of 50 held for each process: 90 accounts heard by two of them opened nothing, nor did 140 homes with a restart between. Now a process only knows when to ask.
7. One client with 160 refused sign-ups a second made the question last 3 seconds. Now the newest 200 requests of a network are read.
8. What a Shield could not send for five hours counted as one hour. Now the time of the accounts counts.
9. Sixty routes were asked about side by side. Now one after the other.
10. Two costs were missing above.

Its five changes to the code that no test had noticed each fail one now.

**Also in this slice:** the evidence of an Incident about an exploit is now bounded by the time of receipt. PostgreSQL does not know how few Events a patch hit, and read an index over all Events of the App: 14 to 130 ms with 100,000 of them, now 0.1 to 0.6.

**Second review** (2026-12-23), of the corrections alone, by somebody else again: one high finding, two medium and three low, all reproduced and corrected, and its scripts run again.

1. High: whoever sent 200 requests or more between 75 seconds and five minutes after his account counted as somebody who had asked for nothing else, since the page he opened first was not among the newest 200. An App that asks the server every second was told of with a hundred newcomers. Now only what had arrived when he is judged is looked at.
2. Of one network only the hour before its newest account counted: 99 accounts that came late and one of now, or one from a server whose clock is an hour ahead, were not told of. Now its busiest hour counts.
3. The objective for the time to a Detection (SLO-05) got a bad sample for every ordinary account while the database was away, and a good one for Detections that had waited for their turn. Now a failed question says nothing, and what the next one finds counts from the first.
4. The limit about a restart above was not written down.
5. After the system's clock was set back an hour, a route was not asked about for that hour.
6. Changes to the code that no test noticed: accounts that came while the others were judged, and what is left after a purge or a stop, are tested now; a line that did nothing is gone.

The first run of CI showed that a restore from a dump that breaks off in the middle of a row named the wrong program: psql, which complains about half a row, and not pg_restore. Whether it did depended on the size of the dump, and this migration made it longer. Now whoever ended first says why (Jev: `first_to_end` 0.96, confidence 0.95, over a test that accepts both).

**Jev on the diff** (after the corrections): gate *escalate*, composite 0.65, lowest safe to apply 0.39 (`sign-ups.ts`); review *review*, composite 0.77, safe to apply 0.59, with a part of the context cut off. Its reason is its own low confidence; it named no defect. Of the five claims it verified four (0.19 to 0.66) and called the one about honest newcomers unsupported, because its test was in the part cut off; with that test and the statement as evidence it verified it (0.72). The weakest, that two hundred homes open an Incident, rests on the replay: 3 of 3 on both Apps.
