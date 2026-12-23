# 38. An Incident opens without reading everything

**Status:** built 2026-12-23, D-292.

**Goal:** a customer opens an Incident and sees it at once, however many Events are stored. Today the database reads every Event of the App for it, and for the export of a data subject every Event of every customer.

**Why it does.** Three indexes on `events` stood over parts of the payload (`payload->'actor'->>'ip_prefix'`, `…'ip_hash'`). Requests run under row-level security, and there PostgreSQL uses an index for a condition only if the operator is leakproof, that is, if it cannot tell anything of a row that the policy hides. `->>` is not marked so. The indexes cost every insert and served nobody but the owner of the tables. A plan made as the owner showed them in use, which is why nobody saw it.

**What to build**

1. **Two columns of `events`**, `ip_prefix` and `ip_hash`, which PostgreSQL derives from the payload and stores (`GENERATED ALWAYS AS … STORED`). They hold for Events from before, and no writer can forget them or say another.
2. **Two indexes in place of three**: by network and time, and by client and time. The second serves a data subject as well.
3. **The conditions name the columns**: evidence and Actors of an Incident, the Policy versions that its Events name, a client's own Events for the Enumeration rule, the block of an Actor, the export and the erasure of a data subject.
4. The evidence of an Incident about a sign-in route is of all networks. It names the type of its Events (there is one), and so finds the index that begins with the time.
5. **A test that explains every such statement as the request role**, as it is sent, and wants each scan of `events` bounded by a network, a client, a time or an identifier.

**Decisions (Jev)**

- The slice: `indexed_reads_under_rls` 0.98 (0.98), over a rule for accounts made in bulk (0.01) and the false alarms about exploits (0.01).
- How: `generated_columns` 0.80 (0.77), over columns that the API writes and a job that fills the old Events (0.08), functions that run as the owner, past row-level security (0.02), and marking the operator as leakproof (0), which needs a superuser.

**Result** on PostgreSQL 16, 1,000,000 Events of ten customers in 30 days, each network 200 of them, as the request role:

| Read | Before | Now |
|---|---|---|
| Evidence of an Incident that lasts 30 days | 465 ms | 0.1 ms |
| Its Actors | 393 ms | 0.3 ms |
| A client's own Events (at each question of the Enumeration rule) | 415 ms | 0.2 ms |
| Events of a data subject | 164 ms on three cores | 0.2 ms |

The first three grew with the Events of the App, the last with those of all customers. Now all grow with what they answer.

**Cost.** Storing 20,000 Events takes 650 to 760 ms instead of 610 to 660. For 400,000 Events the indexes shrink from 283 to 255 MB and the table grows from 313 to 360 MB.

**Honest limits**

- The migration rewrites the table: 6.6 seconds for 400,000 Events, and nobody reads or writes it meanwhile. Nobody hosts the product yet; whoever has many millions of Events plans for it (OPERATION.md §3.1).
- The hits of a Virtual patch still read all Events of the App that name any patch: 0.5 ms for 200 of them. It grows with the attacks, not with the traffic.
- The rules about a whole App (Distributed credential stuffing, a route that refuses everybody) read a span of time of the App, as they have to.
- The export of an Organization now holds the two columns beside the payload that they come from.
