# 35. A page read through Google Translate is no clone

**Status:** built 2026-12-22, D-289.

**Goal:** somebody opens a customer's page in Google Translate. Google serves it from `https://shop-example.translate.goog`, the Clone Beacon in the bundle reports that origin, and the customer gets a High "Clone detected" Incident about its own page. In the replay that is every flagged session of the pack: 3 of 1,000, over the target of 0.1 %.

**What to build**

1. The report also says what Google put into the page's address about the host: the parameters `_x_tr_hp` (the front part of a name) and `_x_tr_enc`, nothing else of the query (`g`, at most 99 characters).
2. The API works out from the origin and `g` which host the page has, as Google describes it, and takes the page for an allowed one when that host is one of the Build's allowed origins.
3. Every other page under `translate.goog` is a clone as before. Phishers use the service because its domain is trusted: a copy at `evil.com` reads as `evil-com.translate.goog` and opens an Incident.
4. The replay gets such attacks as variants (corpus version 5).

**How Google names a page** ([Google's description, for ad networks](https://developers.google.com/search/docs/appearance/ad-network-and-translation)): in the host name each hyphen becomes two and each dot one. An internationalised name begins with `0-` in place of `xn--`. `1-` goes in front of a name that DNS would refuse. Of a name longer than 63 characters the front part moves into the address.

**Why the origin alone is not enough.** The first version compared only the origin. The review showed that Google takes the front part from any link: `https://hub-com.translate.goog/?_x_tr_hp=git` shows github.com. Somebody with a copy at `evilbrand.com` could hand out `https://brand-com.translate.goog/?_x_tr_hp=evil`, and the Incident that opened before this slice would be gone.

**Decisions (Jev)**

- First `api_exact_encoding` 0.97 (confidence 0.97): the API compares the origin with the name it works out, over listing it by hand, ignoring all of `translate.goog`, a longer statement and Harden adding the origin. That was before the finding above.
- After the review `report_front_part_old_as_before` 0.87 (0.85): the statement reports the front part, and a report without it, from a bundle hardened earlier, stays a clone. Over keeping the gap and saying so (0.01), trusting older bundles (0.04), a milder Incident (0.02) and dropping the slice (0.01).
- `_x_tr_enc` too, and 720 bytes in place of 700 for the statement: `report_enc_too_limit_720` 0.74 (0.69). Without it `0.bcher-kva.de` has the same name as `xn--bcher-kva.de`.
- Measured, the statement was 738 bytes, because the value has to be cut. Shorten it rather than raise the limit again: `stay_at_720_shortened` 0.53 (**0.41**, weak).
- The statement is 79 bytes longer (64 with gzip), and in the small example shop of the browser tests the integrity marker found no room any more. `larger_example_shop` 0.91 (0.89), over a larger size budget for everybody, a shorter statement and planting the marker first.

**Honest limits**

- The false alarm ends with the next Build that is hardened with this version. Harden 0.2.0 on npm has the old statement.
- Only Google Translate. Services that show every site under one origin (web archives, Yandex and Bing translation) report that origin, which says nothing about the page: a customer who wants them silent lists them with `--origin`, and then sees no clone read through them.
- The scheme and the port that Google serves are parameters as well, and the beacon does not report them. An allowed origin with a port gets no exception, so its page stays a false alarm in Google Translate. A copy on the customer's own host name, without TLS or on another port, is reported at its own address and not in Google Translate.
- Decoys, beacon and integrity marker go into one file, within 35 % of its size with gzip. For all three that file must have about 2.9 KB with gzip (2.7 KB before). In a smaller one the marker is left out, as before, and the report of the run says so.
- Somebody who edits the copied bundle can remove the beacon or change what it says, as before.

**Result** (baseline of 2026-12-22, corpus version 5)

| Clone Beacon | Before | Now |
|---|---|---|
| Found | 100 % (15 of 15) | 100 % (21 of 21; new: a copy read through Google Translate, and one on a domain that ends in ours under our name there) |
| Benign flagged | 3 of 1,000 (0.3 %) | 0 of 1,000 |

It is the first of the ten packs that meets both targets of QASUITE TC-RDR-002. No other pack changed.

**Independent review (2026-12-22):** three findings about the first version, all reproduced: the gap above (medium), an allowed origin with a port does have a name at Google (low), and scheme and port share one origin (low; both now under the limits). The encoding agreed with Google's own decoder on 151,976 random names and with the live service on 60. Of 38 mutants ten survived; the four that mattered have tests now.
