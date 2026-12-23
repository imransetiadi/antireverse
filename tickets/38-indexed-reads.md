# 38. An Incident opens without reading everything

**Status:** built 2026-12-23, D-292.

**Goal:** a customer opens an Incident and sees it at once, however many Events are stored. Today the database reads every Event of the App for it, and for the export of a data subject every Event of every customer.

**Why it does.** Three indexes on `events` stood over parts of the payload (`payload->'actor'->>'ip_prefix'`, `…'ip_hash'`). Requests run under row-level security, and there PostgreSQL uses an index for a condition only if the operator is leakproof, that is, if it cannot tell anything of a row that the policy hides. `->>` is not marked so. The indexes cost every insert, and what they knew of networks and clients served nobody but the owner of the tables. A plan made as the owner showed them in use, which is why nobody saw it.

**What to build**

1. **Two columns of `events`**, `ip_prefix` and `ip_hash`, which PostgreSQL derives from the payload and stores (`GENERATED ALWAYS AS … STORED`). They hold for Events from before, and no writer can forget them or say another.
2. **Two indexes in place of three**: by network and time, and by client and time. The second serves a data subject as well.
3. **The conditions name the columns**: evidence and Actors of an Incident, the Policy versions that its Events name, a client's own Events for the Enumeration rule, the block of an Actor, the export and the erasure of a data subject.
4. The evidence of an Incident about a sign-in route is of all networks. It names the type of its Events (there is one), and so finds the index that begins with the time.
   PostgreSQL expects fewer of them than the twenty that are shown, and would fetch and sort the whole span: for this one read it is kept to the index.
5. **Safe mode** begins after the last Event received. It looks for Events of the last millisecond only: an older one moves nothing, and the last one of a quiet Environment may be a month back.
6. **The question whether sign-ins are refused everywhere** gets its times worked out by the API. PostgreSQL 16.16 uses no index for a time that the query works out for each span: it now takes such arithmetic for leaky ("Treat application of a leaky function to a CaseTestExpr or internal Param node as leaky").
7. **A test that explains these statements as the request role**, as they are sent, and wants each scan of `events` bounded by a network, a client, a time or an identifier.

**Decisions (Jev)**

- The slice: `indexed_reads_under_rls` 0.98 (0.98), over a rule for accounts made in bulk (0.01) and the false alarms about exploits (0.01).
- How: `generated_columns` 0.80 (0.77), over columns that the API writes and a job that fills the old Events (0.08), functions that run as the owner, past row-level security (0.02), and marking the operator as leakproof (0), which needs a superuser.
- The evidence of a long Incident about a route: `planner_setting` 0.62 (0.56), over a partial index of refused answers (0.07), which would cost every refused answer 5 % and leave seven days at 100 ms, both (0.09), or leaving it (0.07).
- The set-up page of an Environment that was first used late: `record_first` 0.67 (0.60), over an index that makes storing Events 18 % slower (0.05) and a note (0.15). It writes, so it is a slice of its own: 39.

**Result** on PostgreSQL 16, 1,000,000 Events of ten customers in 30 days, each network 200 of them, as the request role:

| Read | Before | Now |
|---|---|---|
| Evidence of an Incident that lasts 30 days | 465 ms | 0.1 ms |
| Its Actors | 393 ms | 0.3 ms |
| A client's own Events (at each question of the Enumeration rule) | 415 ms | 0.2 ms |
| Events of a data subject | 164 ms on three cores | 0.2 ms |
| Evidence about a route, 30 days (600,000 Events, 360,000 of the App) | 443 ms | 0.5 ms |
| Whether sign-ins are refused everywhere, on 16.16 (600,000 Events, 360,000 of the App) | 2,992 ms | 1 ms |
| Safe mode for an Environment that was last used 28 days ago (reviewer) | 340 to 530 ms | 4 ms |

They grew with the Events of the App, that of the data subject with those of all customers. Now they grow with the Events of that network or client in that time.

**Cost.** Storing 20,000 Events takes 650 to 760 ms instead of 610 to 660. For 400,000 Events the indexes shrink from 283 to 255 MB and the table grows from 313 to 360 MB.

**Honest limits**

- The migration rewrites the table: 6.6 seconds for 400,000 Events, 19 to 23 for a million with the start of the API, and nobody reads or writes it meanwhile. The database grew from 1.6 to 3.1 GB while it ran. Nobody hosts the product yet; whoever has many millions of Events plans for it (OPERATION.md §3.1).
- The hits of a Virtual patch still read all Events of the App that name any patch: 0.5 ms for 200 of them. It grows with the attacks, not with the traffic.
- A network with 60,000 Events in an Incident's span: its Actors take 130 to 160 ms, 1 to 1.2 seconds for failed sign-ins.
- The Actors of an Incident about a route are counted over its whole span: 290 ms for 360,000 Events.
- The set-up page of an Environment first used after a month of production reads all Events before it (182 ms for 342,000), every five seconds while it is open and set-up is not finished: slice 39.
- Right after a restore PostgreSQL knows nothing of its tables until it has looked at them by itself, within minutes. Until then the question whether sign-ins are refused everywhere took 14 seconds at a million Events, before this slice as well.
- The rules about a whole App (Distributed credential stuffing, a route that refuses everybody) read a span of time of the App, as they have to.
- The export of an Organization now holds the two columns beside the payload that they come from.

## Independent review

One round, on PostgreSQL 16 with a million Events. It found the same answers for 15 odd payloads, the migration sound for an ordinary owner, backup and restore the same, and no statement slower. Corrected, each with a test that failed first: a test in `data-subjects.test.ts` that looked for the old index (high; it had not been run); the evidence of a long Incident about a route, and safe mode in a quiet Environment (medium); the tests did not see the statement inside `subject_erase`, the exploit evidence, the hits of the patches or an index without its time (medium). Nine mutants, eight caught at once, the ninth after one more expectation. Sentences here and in OPERATION.md put right (low). Left as limits: the set-up page (slice 39), the first minutes after a restore.

The new test then failed in CI and nowhere else: CI runs the newest PostgreSQL 16, which was 16.16, and the machine of the review 16.15. Point 6 is what it found; the same failure was seen on a local 16.16 before the change, and none after.

Jev on the diff: gate *escalate* and review *review*, for low confidence (composite 0.73 and 0.79; lowest for the migration, 0.38 safe to apply, because it rewrites the table), no defect named; all four claims verified.
