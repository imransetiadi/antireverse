# 35. A page read through Google Translate is no clone

**Status:** in work, 2026-12-22, D-289.

**Goal:** somebody opens a customer's page in Google Translate. Google serves it from `https://shop-example.translate.goog`, the Clone Beacon in the bundle reports that origin, and the customer gets a High "Clone detected" Incident about its own page. In the replay that is every flagged session of the pack: 3 of 1,000, over the target of 0.1 %.

**What to build**

1. The API works out the name under which Google Translate serves each allowed origin of the Build. A report from exactly that origin counts as allowed.
2. Every other name under `translate.goog` is a clone as before. Phishers use the service because its domain is trusted: a copy at `evil.com` reads as `evil-com.translate.goog` and opens an Incident.
3. The replay gets that attack as a variant (corpus version 5).

**How Google names a page** ([Google's description, for ad networks](https://developers.google.com/search/docs/appearance/ad-network-and-translation)): in the host name each hyphen becomes two and each dot one. An internationalised name loses its `xn--` and gets `0-` in front. A name whose third and fourth character would both be hyphens gets `1-` in front, because such names are reserved. Of a name that is longer than 63 characters the end stays, and the rest goes into the address, which the beacon does not report. The description is for decoding; the last two conditions follow from its examples, and the tests hold all of them.

**Decision (Jev)**

- `api_exact_encoding` 0.97 (confidence 0.97), over asking customers to list the origin by hand (0.01), ignoring all of `translate.goog` (0), a longer planted statement (0) and Harden adding the origin (0). Bundles that are deployed already need no new build.

**Honest limits**

- Only Google Translate. Services that show every site under one origin (web archives, Yandex and Bing translation) report that origin, which says nothing about the page: a customer who wants them silent lists them with `--origin`, and then sees no clone read through them.
- An allowed origin with a port, or an address in place of a name, has no name there.
- Of a host name whose encoding is longer than 63 characters only the end is compared. A copy on a domain that ends the same is taken for the original while it is read through Google Translate, and reported everywhere else.
- For an internationalised name, a copy on the subdomain `0.` of the domain without `xn--` has the same name, with the same consequence.

**Result** (baseline of 2026-12-22, corpus version 5)

| Clone Beacon | Before | Now |
|---|---|---|
| Found | 100 % (15 of 15) | 100 % (18 of 18; the new variant is a copy read through Google Translate) |
| Benign flagged | 3 of 1,000 (0.3 %) | 0 of 1,000 |

It is the first of the ten packs that meets both targets of QASUITE TC-RDR-002. No other pack changed.
