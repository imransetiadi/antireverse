// Slice 34 through the Express adapter: `request.new_object` says whether the client asks for an object it did not ask
// for a short time ago, and nothing of the Event says which.
import net from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { type BundleLimitRule, type BundlePatch, EventBatchSchema, type ShieldEvent } from "@antireverse/protocol";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { describeClient } from "../src/containment.ts";
import { createExpressMiddleware } from "../src/express.ts";
import { createShield, type Shield, type ShieldConfig } from "../src/index.ts";
import { type Captured, captureShield, KEY, type Listening, listen, wildcard } from "./helpers.ts";
import { createSigner, fakeApi, NOW, payload, rule, signed } from "./policy-helpers.ts";

const open: Listening[] = [];
const captured: Captured[] = [];
const shields: Shield[] = [];
afterEach(async () => {
  for (const listening of open.splice(0)) await listening.stop();
  for (const { shield } of captured.splice(0)) await shield.close();
  for (const shield of shields.splice(0)) await shield.close();
});

/** One request in ten seconds may change a note. */
const LIMIT: BundleLimitRule = {
  id: "rul_00000000000000000000c001",
  path: "/notes/*",
  methods: ["PUT"],
  action: "throttle",
  mode: "enforce",
  limit: { requests: 1, window_s: 10, key: "ip", count: "requests" },
};

interface Site {
  base: string;
  port: number;
  clock: { now: number };
  client: { address: string | undefined };
  /** Sends the requests one after the other and gives `new_object` of each Event. */
  marks(...requests: [method: string, path: string][]): Promise<(boolean | undefined)[]>;
  events(count: number): Promise<ShieldEvent[]>;
}

async function site(config: Partial<ShieldConfig> = {}): Promise<Site> {
  const clock = { now: NOW };
  const client: { address: string | undefined } = { address: "203.0.113.9" };
  const own = captureShield({ now: () => clock.now, clientAddress: () => client.address, ...config });
  captured.push(own);
  const app = express();
  app.use(own.shield.express());
  app.get("/session", (_req, res) => void res.json({}));
  app.get("/orders/:id", (req, res) => {
    const { id } = req.params;
    if (id === "slow") return; // never answers
    res.status(req.query.format === "bad" ? 400 : Number(id) < 10 ? 200 : 403).json({});
  });
  app.options("/orders/:id", (_req, res) => void res.status(204).end());
  app.delete("/orders/:id", (_req, res) => void res.status(403).json({}));
  app.get(`/files/${wildcard("path")}`, (_req, res) => void res.status(404).json({}));
  app.get(/^\/old\/(\d+)$/, (_req, res) => void res.status(410).json({}));
  const nested = express.Router();
  nested.get("/", (_req, res) => void res.status(404).json({}));
  app.use("/shops/:shop", nested);
  const listening = await listen(app);
  open.push(listening);
  let sent = 0;
  return {
    base: listening.base,
    port: listening.port,
    clock,
    client,
    events: own.events,
    async marks(...requests) {
      for (const [method, path] of requests) {
        await (await fetch(`${listening.base}${path}`, { method })).arrayBuffer();
        sent++;
        for (let i = 0; i < 400 && own.recorded() < sent; i++) await sleep(5);
      }
      return (await own.events(sent)).slice(sent - requests.length).map((event) => event.request.new_object);
    },
  };
}

describe("an object that is new to the client", () => {
  it("is marked once, on every route with a parameter", async () => {
    const { marks } = await site();
    expect(
      await marks(
        ["GET", "/orders/1"],
        ["GET", "/orders/2"],
        ["GET", "/orders/1"],
        ["GET", "/orders/1?again=1"],
        ["GET", "/orders/55"],
        ["GET", "/orders/55"],
        ["DELETE", "/orders/55"],
        ["GET", "/files/a/b"],
        ["GET", "/files/a/b"],
        ["GET", "/old/7"],
        ["GET", "/old/7"],
        ["GET", "/shops/3"],
        ["GET", "/shops/3"],
      ),
    ).toEqual([true, true, false, false, true, false, true, true, false, true, false, true, false]);
  });

  it("is not looked for without a parameter, without a route, or in a preflight", async () => {
    const { marks } = await site();
    expect(
      await marks(["GET", "/session"], ["GET", "/nothing/5"], ["OPTIONS", "/orders/1"], ["GET", "/orders/1"]),
    ).toEqual([undefined, undefined, undefined, true]);
  });

  it("is new again with another answer: a request that is answered with 400 does not hide the refusal", async () => {
    const { marks } = await site();
    expect(await marks(["GET", "/orders/55?format=bad"], ["GET", "/orders/55"])).toEqual([true, true]);
  });

  it("is new again after five minutes, by Shield's clock", async () => {
    const { marks, clock } = await site();
    expect(await marks(["GET", "/orders/1"])).toEqual([true]);
    clock.now += 299_000;
    expect(await marks(["GET", "/orders/1"])).toEqual([false]);
    clock.now += 301_000;
    expect(await marks(["GET", "/orders/1"])).toEqual([true]);
  });

  it("is new to each client: an IPv4 address, or the /64 of an IPv6 address, as the actor hash is", async () => {
    const { marks, client } = await site();
    const from = async (address: string) => {
      client.address = address;
      return (await marks(["GET", "/orders/1"]))[0];
    };
    expect(await from("203.0.113.9")).toBe(true);
    expect(await from("::ffff:203.0.113.9")).toBe(false);
    expect(await from("203.0.113.10")).toBe(true);
    expect(await from("2001:db8:1:2::1")).toBe(true);
    expect(await from("2001:db8:1:2:ffff::9")).toBe(false);
    expect(await from("2001:db8:1:3::1")).toBe(true);
  });

  it("is not marked for a client nobody knows", async () => {
    const { marks, client } = await site();
    client.address = undefined;
    expect(await marks(["GET", "/orders/1"], ["GET", "/orders/2"])).toEqual([undefined, undefined]);
    client.address = "not an address";
    expect(await marks(["GET", "/orders/1"])).toEqual([undefined]);
  });

  it("is not marked when the client left before the answer: the status of the Event is none", async () => {
    const { port, events } = await site();
    const socket = net.connect(port, "127.0.0.1");
    socket.write("GET /orders/slow HTTP/1.1\r\nhost: x\r\n\r\n");
    await sleep(100);
    socket.destroy();
    const [event] = await events(1);
    expect(event?.request).toMatchObject({ route: "/orders/:id", status: 200 });
    expect(event?.request.new_object).toBeUndefined();
  });

  it("carries a tag where the application gave it: the same in every process that has the actor key", async () => {
    const actorKey = "an-actor-key-of-the-customer-32-c";
    const tags = async (config: Partial<ShieldConfig>) => {
      const { marks, events } = await site(config);
      await marks(["GET", "/orders/1"], ["GET", "/orders/2"], ["GET", "/orders/1"], ["GET", "/orders/55"]);
      await marks(["DELETE", "/orders/1"], ["GET", "/session"]);
      return (await events(6)).map((event) => event.request.object_tag);
    };
    const [one, two] = [await tags({ actorKey }), await tags({ actorKey })];
    expect(one).toEqual([expect.any(Number), expect.any(Number), undefined, undefined, undefined, undefined]);
    expect(one[0]).not.toBe(one[1]);
    expect(two).toEqual(one);
    // Without the key it says nothing that could tell one client of a network from another.
    expect(await tags({})).toEqual(Array(6).fill(undefined));
  });

  it("is named by nothing in the Event", async () => {
    const { marks } = await site();
    await marks(["GET", "/orders/771188"], ["GET", "/files/secret-name/x"]);
    const text = captured[0]?.requests.map((request) => `${request.url} ${request.body}`).join() ?? "";
    expect(text).toContain('"new_object":true');
    expect(text).not.toContain("771188");
    expect(text).not.toContain("secret-name");
  });

  it("is left out, and the Event kept, when it cannot be told", async () => {
    const events: ShieldEvent[] = [];
    let errors = 0;
    const app = express();
    app.use(
      createExpressMiddleware({
        decide: () => ({ action: "allow", mode: "monitor", ruleId: null, policyVersion: 0 }),
        client: (address) => describeClient(null, address),
        newObject: () => {
          throw new Error("injected");
        },
        routeOf: () => undefined,
        record: (event) => void events.push(event),
        now: () => NOW,
        clientAddress: undefined,
        onInternalError: () => {
          errors += 1;
        },
      }),
    );
    app.get("/orders/:id", (_req, res) => void res.status(403).json({}));
    const listening = await listen(app);
    open.push(listening);
    await (await fetch(`${listening.base}/orders/1`)).arrayBuffer();
    for (let i = 0; i < 400 && events.length === 0; i++) await sleep(5);
    expect(events.map((event) => event.request)).toEqual([
      { method: "GET", route: "/orders/:id", status: 403, latency_ms: expect.any(Number) },
    ]);
    expect(errors).toBe(1);
  });
});

describe("an answer of Shield itself", () => {
  const signer = createSigner();

  it("is no answer about an object, and does not make the app's own answer an old one", async () => {
    const api = fakeApi();
    const attack: BundlePatch = {
      id: "vp_body_proto",
      mode: "enforce",
      methods: ["POST"],
      conditions: [{ target: "body", op: "contains", value: "__proto__" }],
      advisory: "CVE-2019-10744",
    };
    api.publish(
      signed(
        signer,
        payload(KEY, {
          rules: [rule(1, { path: "/notes/*", methods: ["DELETE"] })],
          limit_rules: [LIMIT],
          patches: [attack],
        }),
      ),
    );
    const shield = createShield({
      key: KEY,
      endpoint: "http://api.test",
      transport: api.transport,
      policyPublicKey: signer.publicKey,
      policyPollIntervalMs: 3_600_000,
      flushIntervalMs: 3_600_000,
      inventory: false,
      now: () => NOW,
      clientAddress: () => "203.0.113.9",
      logger: { warn() {} },
    });
    shields.push(shield);
    await shield.refreshPolicy();
    expect(shield.stats()).toMatchObject({ policyRules: 2, lastPolicyError: null });
    const app = express();
    app.use(shield.express());
    // The parser belongs to the route: the request has its route when Shield refuses the body.
    app.all("/notes/:id", express.json({ verify: shield.verifyBody }), (_req, res) => void res.status(403).json({}));
    app.use(shield.errorHandler());
    const listening = await listen(app);
    open.push(listening);
    const send = async (method: string, body?: string) => {
      const response = await fetch(`${listening.base}/notes/1`, {
        method,
        ...(body === undefined ? {} : { body, headers: { "content-type": "application/json" } }),
      });
      return `${response.status} ${await response.text()}`;
    };
    const blocked = '403 {"error":"request_blocked"}';
    expect(await send("DELETE")).toBe(blocked);
    expect(await send("POST", '{"__proto__":{"a":1}}')).toBe(blocked);
    expect(await send("POST", '{"a":1}')).toBe("403 {}");
    expect(await send("PUT")).toBe("403 {}");
    expect(await send("PUT")).toBe('429 {"error":"rate_limited"}');
    await sleep(50);
    await shield.flush();
    const events = api.posts.flatMap((request) => EventBatchSchema.parse(JSON.parse(request.body ?? "")).events);
    expect(events.map(({ request, decision }) => [request.method, decision.action, request.new_object])).toEqual([
      ["DELETE", "block", undefined],
      ["POST", "block", undefined],
      ["POST", "allow", true],
      ["PUT", "allow", true],
      ["PUT", "throttle", undefined],
    ]);
  });
});
