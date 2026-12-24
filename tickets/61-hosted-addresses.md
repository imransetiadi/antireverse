# 61. The right addresses when Airverse is hosted

**Status:** built and reviewed, 2026-12-24. Decisions D-490 to D-498.

## What is wrong

The container package (`deploy/`, ticket 30) starts and answers, and three things about addresses are wrong in it. The first two were seen on a trial machine; the third was found while reading for them, and it is wrong in every installation.

1. **The set-up code in the Console names an address that nobody outside can reach.** The Console prints the API's address into the code that a customer copies for Shield, Guard and Harden. It takes it from `AR_API_URL`, its own way to the API, and in the package that is `http://api:8787`: a name inside the Compose network.
2. **Behind the package's network everybody is one visitor.** The API counts sign-in codes, passkey sign-ins and attestations by the visitor's network. It believes a forwarded address from a peer on loopback only. In containers no peer is on loopback: the Console, and the proxy through which the public comes, all have addresses of the Compose network. After 30 sign-in codes in a day nobody gets another one.
3. **The Console sends the visitor's address with one call of five.** Only the request for a sign-in code carries it. The routes for signing in with a passkey and for confirming an act by code count networks too (slice 24i made them read the address), and the Console never told them. So 30 open passkey challenges in five minutes, or 30 confirmations by code in a day, were the limit for all customers together, and one visitor could use up the passkey sign-in of everybody.

## What changes

- **`AR_PUBLIC_API_URL`** on the Console: the API's address as customers reach it, for the set-up code. The Compose file requires it, like `AR_CONSOLE_URL`: without it nothing starts, and the message says what it is. Elsewhere it falls back to `AR_API_URL`, so nothing changes for local work.
- **`AR_TRUSTED_PROXIES`** on the API and the Console: the networks whose word about an address is believed. A list of addresses and networks, `attached` (the private networks that this machine or container is directly attached to, and loopback; only as the machine that hands the request over), or `none`. The Compose file sets `attached`. Without the setting everything is as before.
- **Where a request began.** From a trusted peer the API walks `X-Forwarded-For` from its end over the entries that the setting names by address or network; the first other one is the visitor. What a visitor writes into the header stands before that and is never read. An entry that is no address ends the walk at the last one believed.
- **The Console's `X-Airverse-Client-Address`** is believed from a trusted peer or loopback, and only when the request carries no `X-Forwarded-For`. A request with `X-Forwarded-For` came through a proxy, so it is a visitor's, and what it says in the Console's name counts for nothing.
- **Every limit by network uses it:** sign-in codes, passkey challenges, step-up codes, the hashed network in the log of failed sign-ins, attestations and Clone Beacon reports.
- **The Console sends the address with the five calls that count it**, and finds it with the same walk, so a CDN before the proxy no longer makes one visitor of all who come through it.
- **A setting that cannot be read stops the start**, of the API and of the Console, with one line that names it.

## What stays

An installation without the new settings counts as before, with one difference: a request over loopback that carries both `X-Forwarded-For` and the Console's header is a visitor's, and the header no longer counts. Step-up codes count the visitor's network and not the Console's. The API keeps only the network of an address (IPv4 /24, IPv6 /48) and logs none.

## Honest limits

- **A trusted proxy has to write `X-Forwarded-For`.** Caddy, Traefik and the load balancers of the clouds do. nginx does when told (`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). Until it is told, nginx hands on what the visitor wrote, and a trusted nginx is believed. A proxy that cannot write the header has to drop it and `X-Airverse-Client-Address`.
- **`attached` is enough for one proxy.** The networks of those before it (a CDN, a load balancer, a second proxy in a container) are named, or everybody who comes through them is one visitor. Google Cloud's load balancer writes its own address last, and that one is named too.
- **A visitor whose own address is trusted can name another one.** That is the case when visitors sit in a network the setting names. In the package that would take an address of the Compose network.
- **Publishing the API's port without a proxy**, against the guide, can make visitors appear as the Docker host (its userland proxy, rootless Docker). Such an installation sets `none`. A proxy in a container sees IPv6 visitors as the gateway too when its network has no IPv6: they share one limit, and cannot choose their address.
- **`AR_PUBLIC_API_URL` is checked for what cannot work**, not for being public: `http://localhost:8787` and a name of a company's network are accepted.
- **The Console has to reach the API directly.** With `AR_API_URL` set to an address behind a trusted proxy, all its visitors count as the Console again.
- Large networks still share a limit: all visitors of one IPv4 /24 are one network.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-490 | One setting for trusted proxies. A request of a trusted peer with `X-Forwarded-For` came through a proxy and counts for where the walk over the header ends; without it the Console's header counts | `one_list_forwarded_first` 0.71, confidence 0.66, over `shared_secret` 0.18; no requirement contradicted |
| D-491 | The package trusts `attached`, and the word stands for private networks and loopback only | `own_network` 0.82, confidence 0.79; `private_only` 0.72, confidence 0.66, over `all_attached` 0.15 |
| D-492 | `AR_PUBLIC_API_URL`, required by the Compose file, else `AR_API_URL` | `required_in_package` 0.85, confidence 0.82, over a notice on the page as well 0.14 |
| D-493 | The Console walks the header with the same setting | `same_setting` 0.95, confidence 0.94 |
| D-494 | The Console refuses to start on a bad setting | `refuse_to_start` 1.00 |
| D-495 | The five calls whose routes count networks carry the visitor's address | Asked twice, **no pick**: `none` 0.35 and 0.52, confidence 0.22 and 0.42; of the candidates `where_it_is_counted` led both times (0.27, 0.30). Built all the same: the routes were made to read the address in slice 24i, and only the caller was missing |
| D-496 | `attached` counts for the machine that hands the request over, not for entries of the header | `attached_for_the_peer_only` 0.65, **confidence 0.58**. Jev marked "a visitor cannot choose their network" as contradicted; the reviewer's case, tried again on real containers, no longer works |
| D-497 | A request with `X-Forwarded-For` is never the Console's, over loopback too | `only_without_forwarded_for` 0.90, confidence 0.87 |
| D-498 | `AR_PUBLIC_API_URL` refuses what cannot be an address, and the Console's own short name for the API | `only_impossible_ones` 0.53, **confidence 0.44**, with "`http://api:8787` is not accepted" marked as contradicted; so that one case is refused as well |

## Independent review

One reviewer read commit 78dd22e and reproduced each finding on the running package. Three were of medium weight, five small. All are corrected, test first.

| | Finding | Now |
|---|---|---|
| M1 | With nginx in a container beside the package, a visitor chose their network: nginx sees them as the gateway 172.18.0.1, and `attached` stepped over that entry to what the visitor had written | D-496. 45 forged requests through such an nginx: 30 answered, 15 refused |
| M2 | Over loopback the Console's header was believed from a proxy as well, now for step-up codes too, and the sentence that told the operator to drop it was gone | D-497, and the sentence is back for proxies that write no `X-Forwarded-For` |
| M3 | The check on the running package stayed green while broken: its forged addresses were all one network, and it never called the Console | It forges another network with each request, tries the gateway as last entry, posts the Console's sign-in form and reads the page that makes an App. Red with a walk that believes the first entry, and red without a Console |
| L1 | A default nginx hands on a forged `X-Forwarded-For` | OPERATION.md §12 |
| L2 | The check hung when a bad setting was accepted | A limit of 60 seconds |
| L3 | `AR_PUBLIC_API_URL` took `http://api:8787`, `0.0.0.0`, two addresses in one | D-498 |
| L4 | `attached` found nothing and said nothing | A warning at the start |
| L5 | Google's load balancer appends its own address | OPERATION.md §12 |

What held: 200,000 made-up requests without the setting count as before (apart from step-up codes); odd forms of the header; Caddy, Traefik and nginx on the host; all five calls of the Console; bad settings end `next start` and `next dev`. Not tried: real IPv6, rootless Docker, Kubernetes, the load balancers of the clouds. The corrections themselves were read by nobody else.

**Jev on the result:** `jev_gate` verified all five claims, none contradicted (confidence 0.98, 0.96, 0.79, 0.68, 0.50; the lowest is "the review's findings are corrected and the check goes red when broken", where it saw 16 of 24 files). `jev_review`: correctness 1.89 of 2, spec match 1.95 of 2, composite 0.81.
