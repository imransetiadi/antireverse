# Shield

Shield is a middleware for your Node server. It records every request as an Event in the Console and applies your App's Policy. It has no runtime dependencies. It never sends the concrete URL, a header, a cookie, a body or the address of the client: [What Shield sends](#what-shield-sends) lists every field.

Supported today: **Express** 4 and 5 and a plain **Node `http`** server. Next.js, Fastify, Koa and other frameworks are not supported yet.

`@antireverse/shield-node` is on npm: `npm install --save-exact @antireverse/shield-node@0.3.0`. It is plain JavaScript with no dependency and runs on plain Node 22.12. Two alternatives: `npm run sdk:pack` in the Airverse repository writes a tarball (`npm install --ignore-scripts <path>/antireverse-shield-node-<version>.tgz`), or depend on the clone's `packages/shield-node` folder, whose entry point is TypeScript: the server then needs a Node that strips types, or `tsx`. Shield reports to an Airverse API, which is not on a registry: you run it from the repository ([Getting started](getting-started.md)).

## Set up with Express

Shield goes first, before your routes, so it sees every request:

```ts
import express from "express";
import { createShield } from "@antireverse/shield-node";

const app = express();

const shield = createShield({
  key: process.env.AR_SHIELD_KEY,
  endpoint: "http://127.0.0.1:8787",
  policyPublicKey: process.env.AR_POLICY_PUBLIC_KEY, // without it Shield observes only
});
app.use(shield.express());

// … your routes …
```

Install it on the application rather than on a mounted router where you can: the path above Shield is recorded as `(mount)`.

Give the server its keys through the environment:

```bash
export AR_SHIELD_KEY="<the Shield key>"
export AR_POLICY_PUBLIC_KEY="<the policy public key>"
```

When the server stops, call `await shield.close()` to send what is still buffered.

### When Shield does nothing

A missing or bad key does not stop your server: Shield disables itself, logs one line, and requests are served as usual. (An invalid `bodyVerified` option is the exception: `createShield` throws a TypeError at startup.) `shield.stats().disabledReason` says why:

- no Shield key was given, or it is malformed (a Shield key is `ark_<prod|stg|dev>_` followed by 43 characters);
- no endpoint, or the endpoint is not an `http` or `https` URL;
- `AR_SHIELD_DISABLED=1` is set, or `disabled: true` was passed.

## Set up with plain Node `http`

Without Express, call Shield's middleware first in your request handler and pass your own handler as its `next`:

```ts
import http from "node:http";
import { createShield } from "@antireverse/shield-node";

const shield = createShield({
  key: process.env.AR_SHIELD_KEY,
  endpoint: "http://127.0.0.1:8787",
  policyPublicKey: process.env.AR_POLICY_PUBLIC_KEY,
});
const protect = shield.express();

// handle(req, res) is your request handler.
http
  .createServer((req, res) => {
    protect(req, res, () => handle(req, res));
  })
  .listen(3000);
```

When Shield blocks a request, it answers 403 itself and does not call `next`, so your handler does not run.

Without a router Shield cannot name routes: the live feed shows `(unmatched)` as the route of every request. Rules still match the request path.

## Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `AR_SHIELD_KEY` | your code (as in the example) and the reference target | The App's Shield key. Without it Shield is disabled and the server still runs. |
| `AR_POLICY_PUBLIC_KEY` | your code (as in the example) and the reference target | The policy public key. Without it Shield observes only and never blocks. |
| `AR_API_URL` | the reference target | Base URL of the API. Default `http://127.0.0.1:8787`. |
| `AR_SHIELD_DISABLED=1` | Shield | Switches Shield off (unless the `disabled` option says otherwise). |
| `AR_ACTOR_KEY` | Shield (when `actorKey` is not given) | The secret for actor identities. See below. |
| `AR_SHIELD_INVENTORY=0` | Shield (when `inventory` is not given) | Stops sending the list of installed packages. |

## Options

| Option | Default | What it does |
|---|---|---|
| `key` | required | The App's Shield key. |
| `endpoint` | required | Base URL of the Airverse API. |
| `policyPublicKey` | none | Shield applies only Policies signed with this key. Without it Shield fetches no Policy and blocks nothing. |
| `policyPollIntervalMs` | 5,000 | How often Shield asks for the Policy. Never less than 100. |
| `actorKey` | `AR_ACTOR_KEY` | The key of the actor hash: at least 32 characters, no whitespace, not the Shield key. Never sent to Airverse. |
| `bodyVerified` | none | `{ types: ["application/json"] }`: the body types whose parser carries `shield.verifyBody`, for signed requests. |
| `inventory` | true | Sends the installed packages (names, versions, dev flag) at start and every 6 hours, for known-vulnerability Findings. |
| `projectRoot` | the working directory | The folder whose lockfile the inventory reads. |
| `clientAddress` | the socket's remote address | A function returning the client address, for example behind a proxy you trust. Only its network prefix is recorded. |
| `disabled` | `AR_SHIELD_DISABLED === "1"` | Turns Shield off. |
| `logger` | `console` | Receives at most one line per distinct condition. |
| `counterStore` | in memory, per instance | Where limit Rules count. |

`shield.stats()` reports what Shield is doing: Events sent and dropped, the applied Policy version, why the last Policy fetch changed nothing, whether actor hashing is on, and the inventory state. It never contains a key. From 0.2.0, `safeMode` says whether the applied Policy was served in safe mode: `{ scope, since }` with `scope` `app` (this App Environment's switch), `global` (the operator's) or `both`, or `null`. It only reports: the bundle already carries every Rule and patch in Monitor, and Shield 0.1.0 applies the same modes without saying why.

## Monitor and enforce

Every Rule on the App's **Policy** page has a mode:

- **Monitor:** matching requests go through. The Event says what enforce would have done.
- **Enforce:** matching requests are answered `403 {"error":"request_blocked"}` before your handler runs, and appear as *Blocked* in the live feed. A Throttle Rule answers `429` with `Retry-After` over its limit.

A new Rule starts in monitor. **Promote to enforce** publishes a new Policy version; Shields apply it within 15 seconds (they poll every 5 seconds). **Back to monitor** and **Roll back** undo it. A Rule that blocks every request (`/**`) cannot be enforced, and a pattern that starts with a wildcard needs a stronger confirmation.

Without a Policy, Shield runs the built-in Policy (version 0): no Rules, everything allowed, mode *Monitor*.

## Policy key

The API signs every Policy with its own Ed25519 key. Shield applies a Policy only when its signature checks out against `policyPublicKey`; any other Policy is refused.

- The Console shows the key as **Policy public key** right after you create an App and on the App's **Policy** page.
- The API also serves it at `GET /v1/signing-key`.

```bash
curl http://127.0.0.1:8787/v1/signing-key
```

Without the policy public key, Shield observes only: it records Events and never blocks. The API keeps the private key in `signing-key.json` beside its data directory; back it up with the database, because losing it means re-configuring every Shield's `AR_POLICY_PUBLIC_KEY`.

## Signed request bodies

When a Rule has **Require a signed request**, let Shield check bodies through your parser and render its refusals:

```ts
const shield = createShield({ /* … */ bodyVerified: { types: ["application/json"] } });
app.use(shield.express());
app.use(express.json({ verify: shield.verifyBody }));
// … routes …
app.use(shield.errorHandler());
```

On the browser side, Guard signs the requests: see [Guard](guard.md).

## Actor identities

Actor identity is a keyed hash of the client address that only you can compute. Set `AR_ACTOR_KEY` (or `actorKey`) on every server running Shield for the App, 32 or more characters, not the Shield key. Generate one with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

Without it Shield sends no hash: Incidents show no Actors and only network blocks are possible.

## What Shield sends

One Event for each request, in batches, after the response. This is all that is in it:

| Part | Fields | What it says |
|---|---|---|
| The Event | `event_id`, `ts`, `type`, `surface`, `instance_id` | A random id, the time, two constants, and a random id of the server process |
| `request` | `method`, `route`, `status`, `latency_ms` | The route is the template (`/api/orders/:id`), never the address that was asked for |
| | `new_object` | On a route with a parameter, from 0.3.0: whether this client asked for this object for the first time in five minutes. Not which one |
| | `object_tag` | With it, for a GET answered with 2xx and only with an actor key: 16 bits of a hash of client and object under your key. Different objects can be counted, none can be named |
| `decision` | `action`, `mode`, `rule_id`, `policy_version`, `containment_id`, `patch_id`, `patch_body`, `limit_rule_id` | What Shield did, and which Rule, block or patch decided it |
| `actor` | `ip_prefix`, `ip_hash` | The network of the client (the first 24 bits of an IPv4 address, 48 of an IPv6 address), and the [keyed hash](#actor-identities) of its address, or `null` without a key |
| `signals` | `id`, `confidence` | What Shield noticed, such as the use of a decoy key: the id of the Canary, not the key |
| `attestation` | `status`, `verdict`, `risk` | What came of checking the token of Guard. Never the token |
| `signature` | `status`, `body`, `body_listed` | What came of checking a signed request. Never the signature or the hash of the body |
| | `copy`, `others_answered` | Of a request that was sent before, from 0.3.0: which copy it is, and how many others were answered |

Each batch also says which Shield sent it: `protocol`, `sdk.name` and `sdk.version`. The API keeps which released versions (`0.3.0`) an App Environment reported and when, and the Console warns on the App's pages while one of them runs that has a known security hole. The App's **Set up** page lists them.

Apart from Events, Shield sends the list of installed packages at start and every six hours: the name and version of each, whether it is for development only, and the random id of the server process that the Events carry too (`instance_id`). The option `inventory` turns the list off. It asks for the Policy every few seconds.

## Honest limits

- Counters of limit Rules are per Shield instance; several instances multiply the limit.
- Replay protection of signed requests is per Shield instance, and so is the count of copies behind a **Replayed request** Incident.
- Shield records the route template, never the concrete URL. A regular-expression mount is recorded as `(unmatched)`.
- A Rule holds against every spelling of its path that the server may read: percent-encoded, with `..` or empty segments, with a backslash, in capitals. On Windows also against the other names that NTFS gives a file, seen with `express.static`: `private::$INDEX_ALLOCATION`, `secret.txt::$DATA`, and short names such as `CONFID~1` (from 0.3.0). On a Windows server a Rule on `/v1/things/a` therefore also matches `/v1/things/a:run`; elsewhere those are two paths. A virtual patch that names a path compares the path as it is written and once decoded.
- Policies and blocks arrive by polling; there is no push channel yet.

See also: [Getting started](getting-started.md), [Guard](guard.md).
