// Slice 07, contract P4: Shield recognises a Canary in use. A request in which a decoy key is the whole value of a
// header, a cookie, a query parameter or a field of the body (slice 36), or that asks for a decoy route (raw or
// canonical path), adds the signal `canary.touched:<id>` to its Event. Observe only: the response never changes, and the decoy value never leaves
// the process — not in the Event, not in a log line. Review focus 1 and 5.
import net from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { gzipSync } from "node:zlib";
import {
  type BundlePayload,
  BundlePayloadSchema,
  CANARY_LIMITS,
  CANARY_SIGNAL_PREFIX,
  CANARY_VALUE_PATTERNS,
  type Canary,
  canarySignalId,
  EventBatchSchema,
  EXAMPLE_CANARIES,
  ID_PATTERNS,
  parseCanarySignal,
  type ShieldEvent,
  ShieldEventSchema,
} from "@antireverse/protocol";
import express from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BODY_BYTES_MAX,
  bodyCanarySignals,
  canarySignals,
  KEY_LENGTH,
  CANARY_SIGNAL_PREFIX as SHIELD_SIGNAL_PREFIX,
  SIGNALS_MAX,
} from "../src/canary.ts";
import { createExpressMiddleware } from "../src/express.ts";
import { createShield, type Shield } from "../src/index.ts";
import {
  audienceOf,
  CANARIES_MAX,
  CANARY_ID,
  CANARY_KEY_VALUE,
  CANARY_ROUTE_VALUE,
  importPublicKey,
  verifyBundle,
} from "../src/policy/verify.ts";
import { exchange, KEY, type Listening, listen } from "./helpers.ts";
import { createSigner, DAY_MS, EPOCH, type FakeApi, fakeApi, NOW, payload, rule, signed } from "./policy-helpers.ts";

const signer = createSigner();
const [KEY_CANARY, ROUTE_CANARY, ROUTE_CANARY_2] = EXAMPLE_CANARIES as [Canary, Canary, Canary];
const DECOY_KEY = KEY_CANARY.value; // ak_live_083n1BMwZhfu13secInfCOzZrq2cfyQE
const DECOY_ROUTE = ROUTE_CANARY.value; // /api/internal/un539n4s/backup
const KEY_SIGNAL = { id: canarySignalId(KEY_CANARY.id), confidence: 1 };
const ROUTE_SIGNAL = { id: canarySignalId(ROUTE_CANARY.id), confidence: 1 };

/** Every piece of a decoy value that must never leave the process. */
const SECRETS = [DECOY_KEY, DECOY_KEY.slice(8), "un539n4s", "60nekyby"];

const open: Listening[] = [];
const shields: Shield[] = [];
let consoleLines: string[] = [];

beforeEach(() => {
  consoleLines = [];
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      consoleLines.push(args.map(String).join(" "));
    });
  }
});

afterEach(async () => {
  for (const listening of open.splice(0)) await listening.stop();
  for (const shield of shields.splice(0)) await shield.close();
  vi.restoreAllMocks();
});

interface Watched {
  shield: Shield;
  api: FakeApi;
  warnings: string[];
  /** Waits until `count` Events were recorded in total, flushes, and returns every Event sent so far. */
  events(count: number): Promise<ShieldEvent[]>;
  /** Everything that left the process towards the API, and every log line, as text. */
  leaked(): string;
  /** Publishes the payload (a new ETag) and refreshes. */
  publish(overrides: Partial<BundlePayload>): Promise<void>;
}

async function watch(overrides: Partial<BundlePayload> = { canaries: [...EXAMPLE_CANARIES] }): Promise<Watched> {
  const api = fakeApi();
  const warnings: string[] = [];
  const shield = createShield({
    key: KEY,
    endpoint: "http://api.test",
    transport: api.transport,
    policyPublicKey: signer.publicKey,
    policyPollIntervalMs: 3_600_000,
    flushIntervalMs: 3_600_000,
    logger: { warn: (message) => void warnings.push(message) },
  });
  shields.push(shield);
  const publish = async (given: Partial<BundlePayload>): Promise<void> => {
    api.publish(signed(signer, payload(KEY, { version: 7, issued_at: new Date().toISOString(), ...given })));
    await shield.refreshPolicy();
  };
  await publish(overrides);
  const recorded = (): number => shield.stats().buffered + shield.stats().sent + shield.stats().dropped;
  return {
    shield,
    api,
    warnings,
    publish,
    async events(count) {
      for (let i = 0; i < 400 && recorded() < count; i++) await sleep(5);
      await shield.flush();
      return api.posts.flatMap((request) => EventBatchSchema.parse(JSON.parse(request.body ?? "")).events);
    },
    leaked: () =>
      [
        ...api.posts.map((request) => `${request.url} ${JSON.stringify(request.headers)} ${request.body ?? ""}`),
        ...api.gets.map((request) => `${request.url} ${JSON.stringify(request.headers)}`),
        ...warnings,
        ...consoleLines,
        shield.stats().lastPolicyError ?? "",
        shield.stats().lastError ?? "",
      ].join("\n"),
  };
}

/** An application with a data route, a mounted router, and a 404 of its own for everything else. */
function makeApp(shield?: Shield): express.Express {
  const app = express();
  app.disable("x-powered-by");
  if (shield) app.use(shield.express());
  app.get("/api/data", (_req, res) => {
    res.setHeader("x-data", "yes");
    res.json({ items: [1, 2, 3] });
  });
  const router = express.Router();
  router.get("/status", (_req, res) => res.send("ok"));
  app.use("/svc", router);
  app.use((_req, res) => {
    res.status(404).setHeader("x-app", "not-found");
    res.send("no such page");
  });
  return app;
}

async function serve(app: express.Express): Promise<Listening> {
  const listening = await listen(app);
  open.push(listening);
  return listening;
}

const base64 = (text: string): string => Buffer.from(text, "latin1").toString("base64");

/** One request with the request target exactly as given: `fetch` would normalise dot segments. */
function raw(port: number, target: string, headers = ""): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => {
      socket.write(`GET ${target} HTTP/1.1\r\nHost: target.test\r\n${headers}Connection: close\r\n\r\n`);
    });
    let data = "";
    socket.setEncoding("latin1");
    socket.on("data", (chunk: string) => {
      data += chunk;
    });
    socket.on("error", reject);
    socket.on("close", () => resolve(data.replace(/\r\nDate: [^\r]*/i, "")));
  });
}

describe("Shield's Canary bounds are the protocol's", () => {
  it("value patterns, id pattern and the bundle limit agree", () => {
    expect(CANARY_KEY_VALUE.source).toBe(CANARY_VALUE_PATTERNS.key.source);
    expect(CANARY_ROUTE_VALUE.source).toBe(CANARY_VALUE_PATTERNS.route.source);
    expect(CANARY_ID.source).toBe(ID_PATTERNS.cny.source);
    expect(CANARIES_MAX).toBe(CANARY_LIMITS.perBundle);
    // Every value the pattern takes has this length: nothing of another length is looked up.
    expect(CANARY_VALUE_PATTERNS.key.source).toBe("^ak_live_[0-9A-Za-z]{32}$");
    expect(KEY_LENGTH).toBe("ak_live_".length + 32);
    expect(SHIELD_SIGNAL_PREFIX).toBe(CANARY_SIGNAL_PREFIX);
    expect(parseCanarySignal(SHIELD_SIGNAL_PREFIX + KEY_CANARY.id)).toBe(KEY_CANARY.id);
    const signals = (count: number) => Array.from({ length: count }, (_, i) => ({ id: `s${i}`, confidence: 1 }));
    expect(ShieldEventSchema.shape.signals.safeParse(signals(SIGNALS_MAX)).success).toBe(true);
    expect(ShieldEventSchema.shape.signals.safeParse(signals(SIGNALS_MAX + 1)).success).toBe(false);
  });

  it("the example Canaries are valid bundle content", () => {
    expect(BundlePayloadSchema.safeParse(payload(KEY, { canaries: [...EXAMPLE_CANARIES] })).success).toBe(true);
  });
});

describe("verifying the canaries of a bundle", () => {
  const publicKey = importPublicKey(signer.publicKey);
  if (publicKey === null) throw new Error("the test key could not be imported");
  const context = {
    publicKey,
    audience: audienceOf(KEY),
    appliedVersion: 0,
    appliedEpoch: null,
    appliedIssuedAt: 0,
    now: NOW,
  };
  const verifyWith = (canaries: unknown) => verifyBundle(signed(signer, { ...payload(KEY), canaries }), context);

  it("builds one lookup per kind, once per bundle", () => {
    const verified = verifyWith([...EXAMPLE_CANARIES]);
    if (!verified.ok) throw new Error(verified.detail);
    expect([...verified.policy.canaryKeys]).toEqual([[DECOY_KEY, KEY_CANARY.id]]);
    expect([...verified.policy.canaryRoutes]).toEqual([
      [ROUTE_CANARY.value, ROUTE_CANARY.id],
      [ROUTE_CANARY_2.value, ROUTE_CANARY_2.id],
    ]);
  });

  it("a bundle without the field, as before slice 07, has no Canaries", () => {
    const verified = verifyBundle(signed(signer, payload(KEY)), context);
    if (!verified.ok) throw new Error(verified.detail);
    expect(verified.policy.canaryKeys.size).toBe(0);
    expect(verified.policy.canaryRoutes.size).toBe(0);
  });

  it("an empty list is no Canaries; exactly the limit is accepted", () => {
    const empty = verifyWith([]);
    expect(empty.ok && empty.policy.canaryKeys.size + empty.policy.canaryRoutes.size).toBe(0);
    const full = verifyWith(manyKeys(CANARY_LIMITS.perBundle));
    expect(full.ok && full.policy.canaryKeys.size).toBe(CANARY_LIMITS.perBundle);
  });

  // The existing rule for malformed bundle content (a malformed Rule): the whole bundle is refused as `invalid`,
  // and the applied Policy stays. The detail names the entry, never its value.
  it.each([
    ["not a list", { id: KEY_CANARY.id }],
    ["more than the limit", manyKeys(CANARY_LIMITS.perBundle + 1)],
    ["an entry that is not an object", [DECOY_KEY]],
    ["a bad id", [{ ...KEY_CANARY, id: "cny_XYZ" }]],
    ["an unknown kind", [{ ...KEY_CANARY, kind: "config" }]],
    ["a key value that is not a decoy key", [{ ...KEY_CANARY, value: `${DECOY_KEY}x` }]],
    ["a route value given as a key", [{ ...KEY_CANARY, value: DECOY_ROUTE }]],
    ["a key value given as a route", [{ ...ROUTE_CANARY, value: DECOY_KEY }]],
    ["a value that is not text", [{ ...ROUTE_CANARY, value: 42 }]],
  ])("refuses the bundle as invalid for %s, without repeating a value", (_name, canaries) => {
    const verified = verifyWith(canaries);
    expect(verified.ok).toBe(false);
    if (verified.ok) return;
    expect(verified.reason).toBe("invalid");
    for (const secret of SECRETS) expect(verified.detail).not.toContain(secret);
  });
});

/** `count` distinct, well-formed key Canaries. */
function manyKeys(count: number): Canary[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `cny_${i.toString(16).padStart(24, "0")}`,
    kind: "key" as const,
    value: `ak_live_${i.toString(36).padStart(32, "Q")}`,
  }));
}

describe("a request that uses a Canary", () => {
  it.each([
    ["a bearer token", "/api/data", { authorization: `Bearer ${DECOY_KEY}` }],
    ["a bearer token, scheme in lower case", "/api/data", { authorization: `bearer ${DECOY_KEY}` }],
    ["a bearer token, scheme in upper case", "/api/data", { authorization: `BEARER ${DECOY_KEY}` }],
    ["a bearer token after two spaces", "/api/data", { authorization: `Bearer  ${DECOY_KEY}` }],
    ["a bearer token after a tab", "/api/data", { authorization: `Bearer\t${DECOY_KEY}` }],
    ["a bearer token, a scheme nobody knows", "/api/data", { authorization: `ApiKey ${DECOY_KEY}` }],
    ["the whole authorization header", "/api/data", { authorization: DECOY_KEY }],
    ["Basic, as the user name", "/api/data", { authorization: `Basic ${base64(`${DECOY_KEY}:`)}` }],
    ["Basic, as the password", "/api/data", { authorization: `basic ${base64(`api:${DECOY_KEY}`)}` }],
    ["Basic, a long user name", "/api/data", { authorization: `Basic ${base64(`somebody@example.com:${DECOY_KEY}`)}` }],
    ["Basic, a password with colons", "/api/data", { authorization: `Basic ${base64(`${DECOY_KEY}:a:b`)}` }],
    ["Basic, without a colon", "/api/data", { authorization: `Basic ${base64(DECOY_KEY)}` }],
    ["the x-api-key header", "/api/data", { "x-api-key": DECOY_KEY }],
    ["any other header", "/api/data", { "x-auth-token": DECOY_KEY }],
    ["a cookie", "/api/data", { cookie: `key=${DECOY_KEY}` }],
    ["a cookie among others", "/api/data", { cookie: `a=1; session="${DECOY_KEY}" ; b=2` }],
    ["the api_key query parameter", `/api/data?api_key=${DECOY_KEY}`, {}],
    ["the api_key query parameter among others", `/api/data?page=2&api_key=${DECOY_KEY}&sort=asc`, {}],
    ["any other query parameter", `/api/data?page=2&token=${DECOY_KEY}`, {}],
    ["a query parameter with an encoded letter", `/api/data?apikey=%61${DECOY_KEY.slice(1)}`, {}],
    ["a key on an unrouted path", `/elsewhere?api_key=${DECOY_KEY}`, {}],
  ])("adds the key Canary's signal for %s", async (_name, path, headers) => {
    const watched = await watch();
    const { base } = await serve(makeApp(watched.shield));
    await exchange(base + path, { headers });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL]);
  });

  it.each([
    ["the raw path", DECOY_ROUTE],
    ["the raw path with a query", `${DECOY_ROUTE}?x=1`],
    ["the raw path with a trailing slash", `${DECOY_ROUTE}/`],
    ["a percent-encoded path", "/api/internal/%75n539n4s/backup"],
    ["a double-encoded path", "/api/internal/%2575n539n4s/backup"],
    ["a path with dot segments", "/api/data/../internal/./un539n4s/backup"],
    ["a path with an empty segment", "/api//internal/un539n4s/backup"],
    // Route Canaries match without regard to case, as Rules do and as Express routes (Jev: case_insensitive, 1.0).
    ["the path in upper case", DECOY_ROUTE.toUpperCase()],
    ["the path in mixed case", "/Api/INTERNAL/Un539N4s/BackUp"],
    ["an encoded mixed-case path", "/API/internal/%55n539N4S/Backup"],
  ])("adds the route Canary's signal for %s", async (_name, target) => {
    const watched = await watch();
    const { port } = await serve(makeApp(watched.shield));
    await raw(port, target);
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([ROUTE_SIGNAL]);
  });

  it("matches the full path under a mounted router (baseUrl + path)", async () => {
    const watched = await watch();
    const app = express();
    const router = express.Router();
    router.use(watched.shield.express());
    router.use((_req, res) => void res.status(404).send("none"));
    app.use("/api", router);
    const { port } = await serve(app);
    await raw(port, DECOY_ROUTE);
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([ROUTE_SIGNAL]);
  });

  it.each([
    ["a prefix of the key as bearer", "/api/data", { authorization: `Bearer ${DECOY_KEY.slice(0, -1)}` }],
    ["the key with a suffix as bearer", "/api/data", { authorization: `Bearer ${DECOY_KEY}0` }],
    ["the key in another case as bearer", "/api/data", { authorization: `Bearer ${DECOY_KEY.toUpperCase()}` }],
    ["the key glued to the scheme", "/api/data", { authorization: `Bearer${DECOY_KEY}` }],
    ["the key followed by more text as bearer", "/api/data", { authorization: `Bearer ${DECOY_KEY} extra` }],
    ["text around the key in a header", "/api/data", { "x-note": `const key="${DECOY_KEY}"` }],
    ["one word before the key in a header", "/api/data", { "x-note": `see ${DECOY_KEY}` }],
    ["a scheme of five letters that is not Basic", "/api/data", { authorization: `Other ${base64(`${DECOY_KEY}:`)}` }],
    ["one quote before the key and a letter after it in a cookie", "/api/data", { cookie: `k="${DECOY_KEY}x` }],
    ["a letter before the key and one quote after it in a cookie", "/api/data", { cookie: `k=x${DECOY_KEY}"` }],
    ["text and an equals sign before the key in a cookie", "/api/data", { cookie: `note=key=${DECOY_KEY}` }],
    ["the key as the name of a query parameter", `/api/data?${DECOY_KEY}&x=1`, {}],
    ["text around the key in Basic", "/api/data", { authorization: `Basic ${base64(`x${DECOY_KEY}:`)}` }],
    ["text around the key in a cookie", "/api/data", { cookie: `note=see ${DECOY_KEY}; other=${DECOY_KEY}x` }],
    ["the key as the name of a cookie", "/api/data", { cookie: `${DECOY_KEY}=1; ${DECOY_KEY}` }],
    ["a prefix of the key as x-api-key", "/api/data", { "x-api-key": DECOY_KEY.slice(0, -1) }],
    ["text around the key in a query parameter", `/api/data?q=what+is+${DECOY_KEY}`, {}],
    ["the key with a suffix as api_key", `/api/data?api_key=${DECOY_KEY}0`, {}],
    ["the key in the path", `/api/${DECOY_KEY}`, {}],
    ["a prefix of the route", "/api/internal/un539n4s", {}],
    ["the route with a suffix", `${DECOY_ROUTE}x`, {}],
    ["the route below another prefix", `/v2${DECOY_ROUTE}`, {}],
    ["another segment in upper case", "/API/INTERNAL/UN539N4X/BACKUP", {}],
    ["another word in mixed case", "/Api/Internal/Un539n4s/Export", {}],
    ["the route in the query", `/api/data?next=${DECOY_ROUTE}`, {}],
  ])("does not signal for %s", async (_name, path, headers) => {
    const watched = await watch();
    const { base } = await serve(makeApp(watched.shield));
    await exchange(base + path, { headers });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([]);
  });

  it("dedupes: the same key three ways is one signal; a key and a route are two", async () => {
    const watched = await watch();
    const { base } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data?api_key=${DECOY_KEY}&api_key=${DECOY_KEY}`, {
      headers: { authorization: `Bearer ${DECOY_KEY}`, "x-api-key": DECOY_KEY, cookie: `k=${DECOY_KEY}` },
    });
    await exchange(`${base}${DECOY_ROUTE}?api_key=${DECOY_KEY}`);
    const events = await watched.events(2);
    expect(events.map((event) => event.signals)).toEqual([[KEY_SIGNAL], [KEY_SIGNAL, ROUTE_SIGNAL]]);
  });

  it("adds at most 32 signals, and the Event stays valid", async () => {
    const keys = manyKeys(40);
    const watched = await watch({ canaries: keys });
    const { base } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data?${keys.map((canary) => `api_key=${canary.value}`).join("&")}`);
    const [event] = await watched.events(1);
    expect(event?.signals).toHaveLength(32);
    expect(new Set(event?.signals.map((signal) => signal.id)).size).toBe(32);
  });

  it("still signals on a request an Enforce Rule blocks", async () => {
    const watched = await watch({ canaries: [...EXAMPLE_CANARIES], rules: [rule(1, { path: "/api/data" })] });
    const { base } = await serve(makeApp(watched.shield));
    const response = await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });
    expect(response.status).toBe(403);
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL]);
  });

  it("never changes the response: status, headers and body as without Shield", async () => {
    const watched = await watch();
    const withShield = await serve(makeApp(watched.shield));
    const without = await serve(makeApp());
    const requests: [string, Record<string, string>][] = [
      ["/api/data", { authorization: `Bearer ${DECOY_KEY}` }],
      ["/api/data", { "x-api-key": DECOY_KEY }],
      [`/api/data?api_key=${DECOY_KEY}`, {}],
      [DECOY_ROUTE, {}],
      ["/svc/status", { "x-api-key": DECOY_KEY }],
    ];
    for (const [path, headers] of requests) {
      expect(await exchange(withShield.base + path, { headers }), path).toEqual(
        await exchange(without.base + path, { headers }),
      );
    }
    expect(await raw(withShield.port, "/api/internal/%75n539n4s/backup")).toBe(
      await raw(without.port, "/api/internal/%75n539n4s/backup"),
    );
    const events = await watched.events(requests.length + 1);
    expect(events.every((event) => event.signals.length === 1)).toBe(true);
  });

  it("never lets the decoy value leave: not in an Event, a request header, a warning or a console line", async () => {
    const watched = await watch();
    const { base, port } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data?api_key=${DECOY_KEY}`, {
      headers: { authorization: `Bearer ${DECOY_KEY}`, "x-api-key": DECOY_KEY },
    });
    await exchange(`${base}${DECOY_ROUTE}`);
    await exchange(`${base}${ROUTE_CANARY_2.value}`);
    await raw(port, "/api/internal/%75n539n4s/backup");
    const events = await watched.events(4);
    expect(events).toHaveLength(4);
    expect(events.flatMap((event) => event.signals).length).toBe(4);
    // A refused bundle with Canaries must not repeat them either.
    await watched.publish({ canaries: [{ ...KEY_CANARY, value: `${DECOY_KEY}!` }] });
    const leaked = watched.leaked();
    expect(leaked).toContain("canary.touched:");
    for (const secret of SECRETS) expect(leaked).not.toContain(secret);
  });
});

describe("a decoy key in the body (slice 36)", () => {
  /** An application that parses bodies and answers what it read. */
  function parsing(shield?: Shield, extra?: (app: express.Express) => void): express.Express {
    const app = express();
    app.disable("x-powered-by");
    if (shield) app.use(shield.express());
    app.use(express.json(), express.urlencoded({ extended: true }), express.text({ type: "text/plain" }));
    app.use(express.raw({ type: "application/octet-stream" }));
    extra?.(app);
    app.post("/api/data", (req, res) => void res.json({ read: req.body }));
    return app;
  }
  const send = (base: string, type: string, body: string) =>
    exchange(`${base}/api/data`, { method: "POST", headers: { "content-type": type }, body });
  /** The headers of a small body, for calls without a server. */
  const SMALL = { "content-length": "60" };
  const JSON_ = "application/json";
  const FORM = "application/x-www-form-urlencoded";

  it.each([
    ["a JSON field", JSON_, JSON.stringify({ api_key: DECOY_KEY })],
    ["a nested JSON field", JSON_, JSON.stringify({ a: { b: [1, null, { c: DECOY_KEY }] } })],
    ["an item of a JSON list", JSON_, JSON.stringify(["x", DECOY_KEY])],
    ["a JSON string with escapes", JSON_, `{"k":"\\u0061${DECOY_KEY.slice(1)}"}`],
    ["a form field", FORM, `a=1&token=${DECOY_KEY}`],
    ["a nested form field", FORM, `auth[key]=${DECOY_KEY}`],
    ["the whole text", "text/plain", DECOY_KEY],
  ])("adds the signal for %s, and the answer is as without Shield", async (_name, type, body) => {
    const watched = await watch();
    const { base } = await serve(parsing(watched.shield));
    const answer = await send(base, type, body);
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL]);
    const { base: plain } = await serve(parsing());
    expect(answer.body).toBe((await send(plain, type, body)).body);
    for (const secret of SECRETS) expect(watched.leaked()).not.toContain(secret);
  });

  it.each([
    ["a line of the bundle in an error report", JSON_, JSON.stringify({ source: `var k="${DECOY_KEY}";` })],
    ["a post that quotes the key", FORM, `text=what+is+${DECOY_KEY}%3F`],
    ["the source of the bundle", "text/plain", `var k="${DECOY_KEY}";`],
    ["the key as the name of a field", JSON_, JSON.stringify({ [DECOY_KEY]: 1 })],
    ["the key in another case", JSON_, JSON.stringify({ k: DECOY_KEY.toUpperCase() })],
    ["bytes that nobody parsed", "application/octet-stream", DECOY_KEY],
    ["a list of numbers", JSON_, "[1,2,3]"],
  ])("does not signal for %s", async (_name, type, body) => {
    const watched = await watch();
    const { base } = await serve(parsing(watched.shield));
    await send(base, type, body);
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([]);
  });

  it("names a key once that stands in a header and in the body, and a second key besides", async () => {
    const [other] = manyKeys(1) as [Canary];
    const watched = await watch({ canaries: [KEY_CANARY, other] });
    const { base } = await serve(parsing(watched.shield));
    await exchange(`${base}/api/data`, {
      method: "POST",
      headers: { "content-type": JSON_, "x-api-key": DECOY_KEY },
      body: JSON.stringify({ a: DECOY_KEY, b: other.value }),
    });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL, { id: canarySignalId(other.id), confidence: 1 }]);
  });

  it("keeps the signals the request had on arrival", () => {
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    const had = [ROUTE_SIGNAL];
    const now = bodyCanarySignals(loaded, { headers: SMALL, body: { key: DECOY_KEY } }, had);
    expect(now).toEqual([ROUTE_SIGNAL, KEY_SIGNAL]);
    expect(had).toEqual([ROUTE_SIGNAL]);
  });

  it("still signals when the application refuses the request", async () => {
    const watched = await watch();
    const { base } = await serve(
      parsing(watched.shield, (app) => app.use((_req, res) => void res.status(401).send("no such key"))),
    );
    await send(base, JSON_, JSON.stringify({ api_key: DECOY_KEY }));
    const [event] = await watched.events(1);
    expect(event).toMatchObject({ request: { status: 401 }, signals: [KEY_SIGNAL] });
  });

  // A request that Shield refuses never reaches the parser behind it. Its headers and query were read on arrival.
  it("does not see the body of a request that Shield itself refuses, unless it was parsed before Shield", async () => {
    const watched = await watch({ canaries: [...EXAMPLE_CANARIES], rules: [rule(1, { path: "/api/data" })] });
    const body = JSON.stringify({ api_key: DECOY_KEY });
    const { base } = await serve(parsing(watched.shield));
    expect((await send(base, JSON_, body)).status).toBe(403);
    const early = express();
    early.use(express.json(), watched.shield.express());
    const { base: parsedFirst } = await serve(early);
    expect((await send(parsedFirst, JSON_, body)).status).toBe(403);
    const events = await watched.events(2);
    expect(events.map((event) => event.signals)).toEqual([[], [KEY_SIGNAL]]);
  });

  it("looks at no body of unknown size: sent in chunks, or compressed", async () => {
    const watched = await watch();
    const { base } = await serve(parsing(watched.shield));
    const body = JSON.stringify({ api_key: DECOY_KEY });
    const post = (headers: Record<string, string>, given: RequestInit["body"]) =>
      exchange(`${base}/api/data`, {
        method: "POST",
        headers: { "content-type": JSON_, ...headers },
        body: given,
        duplex: "half",
      } as RequestInit);
    const answers = [
      await post({}, body),
      await post({ "content-encoding": "Identity" }, body),
      await post({}, new Blob([body]).stream()),
      await post({ "content-encoding": "gzip" }, new Uint8Array(gzipSync(body))),
    ];
    // The application read the same in all four.
    for (const answer of answers) expect(answer.body).toBe(JSON.stringify({ read: { api_key: DECOY_KEY } }));
    const events = await watched.events(4);
    expect(events.map((event) => event.signals)).toEqual([[KEY_SIGNAL], [KEY_SIGNAL], [], []]);
  });

  it("an error while looking at the body costs neither the Event nor its other signals, and is counted", async () => {
    const recorded: ShieldEvent[] = [];
    let errors = 0;
    const app = express();
    app.use(
      createExpressMiddleware({
        decide: () => ({ action: "allow", mode: "monitor", ruleId: null, policyVersion: 0 }),
        routeOf: () => undefined,
        record: (event) => void recorded.push(event),
        now: () => NOW,
        clientAddress: undefined,
        onInternalError: () => {
          errors += 1;
        },
        signals: () => [KEY_SIGNAL],
        bodySignals: () => {
          throw new Error("made to fail");
        },
      }),
    );
    app.use((_req, res) => void res.send("ok"));
    const { base } = await serve(app);
    expect((await exchange(`${base}/api/data`)).body).toBe("ok");
    for (let i = 0; i < 400 && recorded.length === 0; i++) await sleep(5);
    expect(recorded.map((event) => event.signals)).toEqual([[KEY_SIGNAL]]);
    expect(errors).toBe(1);
  });

  it("runs no code of the application: no getter, no Proxy, no class of its own", async () => {
    const calls: string[] = [];
    class Model {
      get key(): string {
        calls.push("class");
        return DECOY_KEY;
      }
    }
    const spy = new Proxy(
      { key: DECOY_KEY },
      {
        get: (target, name, receiver) => {
          calls.push("proxy get");
          return Reflect.get(target, name, receiver);
        },
        ownKeys: (target) => {
          calls.push("proxy keys");
          return Reflect.ownKeys(target);
        },
        getPrototypeOf: (target) => {
          calls.push("proxy prototype");
          return Reflect.getPrototypeOf(target);
        },
      },
    );
    const getter = {
      get key(): string {
        calls.push("getter");
        return DECOY_KEY;
      },
    };
    const item = Object.defineProperty([] as unknown[], 0, {
      enumerable: true,
      get: () => {
        calls.push("item getter");
        return DECOY_KEY;
      },
    });
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    for (const body of [
      item,
      new Model(),
      Object.assign(new Model(), { a: DECOY_KEY }),
      spy,
      getter,
      [getter, spy, { spy }],
    ]) {
      expect(bodyCanarySignals(loaded, { headers: SMALL, body }, [])).toEqual([]);
    }
    const lazy = Object.defineProperty({ headers: SMALL }, "body", {
      get: () => {
        calls.push("request getter");
        return { key: DECOY_KEY };
      },
    });
    expect(bodyCanarySignals(loaded, lazy, [])).toEqual([]);
    expect(calls).toEqual([]);
    // What a parser makes is read: also objects without a prototype, as `querystring` and form parsers give.
    const bare = Object.assign(Object.create(null) as Record<string, unknown>, { key: DECOY_KEY });
    expect(bodyCanarySignals(loaded, { headers: SMALL, body: bare }, [])).toEqual([KEY_SIGNAL]);
  });

  it("reads at most 1,000 values, those near the top first, and ends on a body that holds itself", () => {
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    const read = (body: unknown) => bodyCanarySignals(loaded, { headers: SMALL, body }, []).length === 1;
    const list = (n: number) => Array.from({ length: n }, (_, i) => i);
    expect(read([...list(999), DECOY_KEY])).toBe(true);
    expect(read([...list(1_000), DECOY_KEY])).toBe(false);
    expect(read({ items: list(5_000), api_key: DECOY_KEY })).toBe(true);
    expect(read({ items: [list(5_000)], deep: { api_key: DECOY_KEY } })).toBe(true);
    expect(read(Object.fromEntries([...list(999).map((n) => [`a${n}`, n]), ["z", DECOY_KEY]]))).toBe(true);
    expect(read(Object.fromEntries([...list(1_000).map((n) => [`a${n}`, n]), ["z", DECOY_KEY]]))).toBe(false);
    expect(read([list(2_000), { api_key: DECOY_KEY }])).toBe(false);
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    loop.list = [loop, loop];
    expect(read(loop)).toBe(false);
    for (const nothing of [undefined, null, 1, true, "", Symbol("x"), () => DECOY_KEY, Buffer.from(DECOY_KEY)]) {
      expect(read(nothing)).toBe(false);
    }
  });

  it("looks only at a body that declares a size of at most 100 KB and no encoding", () => {
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    const read = (headers: Record<string, string> | undefined) =>
      bodyCanarySignals(loaded, { headers, body: { key: DECOY_KEY } } as object, []).length === 1;
    expect(BODY_BYTES_MAX).toBe(100 * 1024);
    const size = { "content-length": String(BODY_BYTES_MAX) };
    expect(read(size)).toBe(true);
    expect(read({ "content-length": String(BODY_BYTES_MAX + 1) })).toBe(false);
    for (const headers of [undefined, {}, { "transfer-encoding": "chunked" }, { "content-length": "many" }]) {
      expect(read(headers)).toBe(false);
    }
    for (const encoding of ["gzip", "deflate", "br", "identity, gzip", "x"]) {
      expect(read({ ...size, "content-encoding": encoding }), encoding).toBe(false);
    }
    for (const encoding of ["identity", "IDENTITY", ""]) {
      expect(read({ ...size, "content-encoding": encoding }), encoding).toBe(true);
    }
  });

  it("does not look at the body when no decoy key is loaded", () => {
    const routesOnly = { canaryKeys: new Map(), canaryRoutes: new Map([[DECOY_ROUTE, ROUTE_CANARY.id]]) };
    const already = [ROUTE_SIGNAL];
    expect(bodyCanarySignals(routesOnly, { headers: SMALL, body: { key: DECOY_KEY } }, already)).toBe(already);
  });
});

describe("a replayed bundle of the applied version", () => {
  const publicKey = importPublicKey(signer.publicKey);
  if (publicKey === null) throw new Error("the test key could not be imported");
  const applied = {
    publicKey,
    audience: audienceOf(KEY),
    appliedVersion: 7,
    appliedEpoch: EPOCH,
    appliedIssuedAt: NOW,
    now: NOW,
  };
  const at = (issuedAt: number, canaries: Canary[] | undefined) =>
    verifyBundle(
      signed(signer, payload(KEY, { version: 7, issued_at: new Date(issuedAt).toISOString(), canaries })),
      applied,
    );

  it("is refused when it was issued before the applied one, without repeating a value", () => {
    const verified = at(NOW - DAY_MS, undefined);
    expect(verified.ok).toBe(false);
    if (verified.ok) return;
    expect(verified.reason).toBe("version");
    for (const secret of SECRETS) expect(verified.detail).not.toContain(secret);
    expect(verified.detail).not.toContain(new Date(NOW).toISOString());
  });

  it("is accepted when it is the same issue (a re-fetch) or a later one with another Canary set", () => {
    const same = at(NOW, [...EXAMPLE_CANARIES]);
    expect(same.ok && same.policy.canaryKeys.size).toBe(1);
    const later = at(NOW + 1_000, []);
    expect(later.ok && later.policy.canaryKeys.size).toBe(0);
  });

  it("a newer version is accepted whatever its issued_at, as before", () => {
    const verified = verifyBundle(
      signed(signer, payload(KEY, { version: 8, issued_at: new Date(NOW - DAY_MS).toISOString() })),
      applied,
    );
    expect(verified.ok).toBe(true);
  });

  it("through the poller: the replay is refused and the applied Canaries stay", async () => {
    const watched = await watch({ canaries: [...EXAMPLE_CANARIES] });
    await watched.publish({ issued_at: new Date(Date.now() - DAY_MS).toISOString() });
    expect(watched.shield.stats().lastPolicyError).toMatch(/^Policy refused \(version\): /);
    const { base } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL]);
  });
});

describe("applying Canaries", () => {
  it("applies a bundle of the same version whose Canary set changed (the API gives it a new ETag)", async () => {
    const watched = await watch({ canaries: [] });
    const { base } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });

    await watched.publish({ canaries: [...EXAMPLE_CANARIES] }); // still version 7
    expect(watched.shield.stats()).toMatchObject({ policyVersion: 7, lastPolicyError: null });
    await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });

    // The next poll sends the new ETag back and the 304 keeps the Canaries.
    await watched.shield.refreshPolicy();
    expect(watched.api.gets.at(-1)?.headers["if-none-match"]).toBe('"bundle-2"');
    await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });

    const events = await watched.events(3);
    expect(events.map((event) => event.signals)).toEqual([[], [KEY_SIGNAL], [KEY_SIGNAL]]);
  });

  it("a bundle without canaries clears them", async () => {
    const watched = await watch();
    const { base } = await serve(makeApp(watched.shield));
    await watched.publish({}); // the payload has no canaries field
    await exchange(`${base}${DECOY_ROUTE}`, { headers: { "x-api-key": DECOY_KEY } });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([]);
  });

  it("a bundle as before slice 07 (no canaries field) still applies its Rules", async () => {
    const watched = await watch({ rules: [rule(1, { path: "/api/data" })] });
    expect(watched.shield.stats()).toMatchObject({ policyVersion: 7, policyRules: 1, lastPolicyError: null });
    const { base } = await serve(makeApp(watched.shield));
    expect((await exchange(`${base}/api/data`)).status).toBe(403);
  });

  it("a bundle with a malformed Canary is refused as invalid; the applied Policy and its Canaries stay", async () => {
    const watched = await watch();
    await watched.publish({ version: 8, canaries: [...EXAMPLE_CANARIES, { ...ROUTE_CANARY, kind: "key" }] });
    expect(watched.shield.stats().policyVersion).toBe(7);
    expect(watched.shield.stats().lastPolicyError).toMatch(
      /^Policy refused \(invalid\): Canary 4: value is not a decoy key$/,
    );
    const { base } = await serve(makeApp(watched.shield));
    await exchange(`${base}/api/data`, { headers: { "x-api-key": DECOY_KEY } });
    const [event] = await watched.events(1);
    expect(event?.signals).toEqual([KEY_SIGNAL]);
  });
});

describe("canarySignals, without Express", () => {
  it("reads the bearer token after one or more spaces or tabs, up to trailing whitespace, and compares it exactly", () => {
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    const signalsOf = (authorization: string) => canarySignals(loaded, { headers: { authorization } }, "/");
    for (const value of [
      `Bearer ${DECOY_KEY}`,
      `bearer  ${DECOY_KEY}`,
      `Bearer\t${DECOY_KEY}`,
      `BEARER \t ${DECOY_KEY}`,
      `Bearer ${DECOY_KEY} `,
      `Bearer ${DECOY_KEY}\t \t`,
    ]) {
      expect(signalsOf(value), JSON.stringify(value)).toEqual([KEY_SIGNAL]);
    }
    for (const value of [
      `Bearer${DECOY_KEY}`,
      `Bearer ${DECOY_KEY} extra`,
      `Bearer ${DECOY_KEY}x`,
      ` Bearer ${DECOY_KEY}`,
      `Bearer ${DECOY_KEY.toLowerCase()}`,
      "Bearer ",
      "Bearer",
    ]) {
      expect(signalsOf(value), JSON.stringify(value)).toEqual([]);
    }
  });

  it("reads the url of a plain node:http request and returns nothing when no Canary is loaded", () => {
    const empty = { canaryKeys: new Map(), canaryRoutes: new Map() };
    const request = { url: DECOY_ROUTE, headers: { "x-api-key": DECOY_KEY } };
    expect(canarySignals(empty, request, DECOY_ROUTE)).toEqual([]);
    const loaded = {
      canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]),
      canaryRoutes: new Map([[DECOY_ROUTE, ROUTE_CANARY.id]]),
    };
    expect(canarySignals(loaded, request, DECOY_ROUTE)).toEqual([KEY_SIGNAL, ROUTE_SIGNAL]);
  });

  it("never throws on headers it cannot read", () => {
    const loaded = { canaryKeys: new Map([[DECOY_KEY, KEY_CANARY.id]]), canaryRoutes: new Map() };
    const odd = { url: 42, headers: { authorization: ["Bearer", DECOY_KEY], "x-api-key": [DECOY_KEY] } };
    expect(canarySignals(loaded, odd as never, "")).toEqual([]);
    expect(canarySignals(loaded, { headers: undefined } as never, "/")).toEqual([]);
  });
});
