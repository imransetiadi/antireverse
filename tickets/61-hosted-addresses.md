# 61. The right addresses when Airverse is hosted

**Status:** in progress, 2026-12-24. Decisions D-490 to D-495.

## What is wrong

The container package (`deploy/`, ticket 30) starts and answers, and three things about addresses are wrong in it. The first two were seen on a trial machine; the third was found while reading for them, and it is wrong in every installation.

1. **The set-up code in the Console names an address that nobody outside can reach.** The Console prints the API's address into the code that a customer copies for Shield, Guard and Harden. It takes it from `AR_API_URL`, its own way to the API, and in the package that is `http://api:8787`: a name inside the Compose network.
2. **Behind the package's network everybody is one visitor.** The API counts sign-in codes, passkey sign-ins and attestations by the visitor's network. It believes a forwarded address from a peer on loopback only. In containers no peer is on loopback: the Console, and the proxy through which the public comes, all have addresses of the Compose network. After 30 sign-in codes in a day nobody gets another one.
3. **The Console sends the visitor's address with one call of five.** Only the request for a sign-in code carries it. The routes for signing in with a passkey and for confirming an act by code count networks too (slice 24i made them read the address), and the Console never told them. So 30 open passkey challenges in five minutes, or 30 confirmations by code in a day, were the limit for all customers together, and one visitor could use up the passkey sign-in of everybody.

## What changes

- **`AR_PUBLIC_API_URL`** on the Console: the API's address as customers reach it, for the set-up code. The Compose file requires it, like `AR_CONSOLE_URL`: without it nothing starts, and the message says what it is. Elsewhere it falls back to `AR_API_URL`, so nothing changes for local work.
- **`AR_TRUSTED_PROXIES`** on the API and the Console: the networks whose word about an address is believed. A list of addresses and networks, `attached` (the private networks that this machine or container is directly attached to, and loopback), or `none`. The Compose file sets `attached`. Without the setting everything is as before.
- **Where a request began.** From a trusted peer the API walks `X-Forwarded-For` from its end over the entries that are trusted proxies themselves; the first that is not one is the visitor. What a visitor writes into the header stands before that and is never read. An entry that is no address ends the walk at the last one believed.
- **The Console's `X-Airverse-Client-Address`** is believed from a trusted peer whose request carries no `X-Forwarded-For`, and from loopback as before. A request with `X-Forwarded-For` came through a proxy, so it is a visitor's, and what it says in the Console's name counts for nothing.
- **Every limit by network uses it:** sign-in codes, passkey challenges, step-up codes, the hashed network in the log of failed sign-ins, attestations and Clone Beacon reports.
- **The Console sends the address with the five calls that count it**, and finds it with the same walk, so a CDN before the proxy no longer makes one visitor of all who come through it.
- **A setting that cannot be read stops the start**, of the API and of the Console, with one line that names it.

## What stays

An installation without the new settings counts as before. The API keeps only the network of an address (IPv4 /24, IPv6 /48) and logs none.

## Honest limits

- **A trusted proxy has to write `X-Forwarded-For`.** Caddy, Traefik and the load balancers of the clouds do. nginx does when told (`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). Behind a trusted proxy that writes none, all visitors count as the proxy, and one who sends the header themselves is believed.
- **A visitor whose own address is trusted can name another one.** That is the case when visitors sit in a network the setting names. In the package that would take an address of the Compose network.
- **Publishing the API's port without a proxy**, against the guide, can make visitors appear as the Docker host (its userland proxy, rootless Docker). Such an installation sets `none`.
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

## Independent review

To be filled in.
