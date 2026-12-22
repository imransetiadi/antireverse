import {
  EXAMPLE_SHIELD_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  type ShieldEvent,
  type StoredEvent,
} from "@antireverse/protocol";
import { actorHash, generateKey, newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Db } from "../src/db/db.ts";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { matchingRules, ruleConditionSql } from "../src/detect/rules.ts";
import { createWalkCheck, OTHERS_EVENTS, SHARED_MS } from "../src/detect/walk.ts";
import { insertKey } from "../src/stores/keys.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  json,
  makeTestApi,
  type TestApi,
  uuidv7,
} from "./helpers.ts";

// Slice 34, D-288: one client is refused one object after another. Events go through ingest, as Shield sends them.

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const RULE_ID = "rul_aaaaaaaaaaaaaaaaaaaaaaaa";
const ORDERS = "/api/orders/:id";

interface App {
  appId: string;
  key: string;
}
interface Answer {
  /** The third part of the address: another network each. */
  network?: number;
  /** The last part of the address. */
  host?: number;
  status?: number;
  /** `null`: the Event does not say. */
  fresh?: boolean | null;
  route?: string;
  method?: ShieldEvent["request"]["method"];
  decision?: Partial<ShieldEvent["decision"]>;
  actor?: Partial<ShieldEvent["actor"]>;
}
const times = (count: number, answer: Answer = {}): Answer[] => Array.from({ length: count }, () => ({ ...answer }));
/** Refused orders of others, a new one each. */
const walk = (count: number, over: Answer = {}) => times(count, over);
const served = (count: number, over: Answer = {}) => times(count, { status: 200, ...over });
const wrongPassword = (count: number, over: Answer = {}) =>
  times(count, { status: 401, method: "POST", route: "/enter", fresh: null, ...over });
/** Each of these networks asked for three orders. */
const others = (from: number, count: number, status: number, over: Answer = {}) =>
  Array.from({ length: count }, (_, n) => times(3, { network: from + n, status, ...over })).flat();

describe("Enumeration", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: (() => void) | undefined;
  let startDetector: (bounds?: { maxKeys?: number; maxKeysPerOrg?: number }) => void;
  let admin: string;
  let organizationId: string;
  let reads = 0;
  let readsOfOthers = 0;
  /** Whether the read of the others fails. */
  let broken = false;
  const alerts: string[] = [];

  beforeAll(async () => {
    api = await makeTestApi({ now });
    const counting: Db = {
      tx: (scope, fn) => {
        reads++;
        return api.db.tx(scope, (q) =>
          fn({
            query: (sql, params) => {
              if (sql.includes(`LIMIT ${OTHERS_EVENTS}`)) {
                readsOfOthers++;
                if (broken) return Promise.reject(new Error("injected"));
              }
              return q.query(sql, params);
            },
          }),
        );
      },
      close: () => Promise.resolve(),
    };
    const notifier = { incidentOpened: (incident: Incident) => void alerts.push(incident.id) };
    startDetector = (bounds) => {
      stop?.();
      detector = createDetector({ db: counting, bus: api.bus, notifier, now, ...bounds });
      stop = detector.start();
    };
    startDetector();
    const organization = await createOrganization(api, "Organization");
    organizationId = organization.organization.id;
    admin = organization.admin_key.key;
  });
  afterAll(async () => {
    stop?.();
    await api.close();
  });

  async function app(): Promise<App> {
    clock.ms += 3 * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }

  const eventOf = (a: App, answer: Answer, n: number): ShieldEvent => {
    const { network = 0, host = 7, status = 403, fresh = true, route = ORDERS, method = "GET" } = answer;
    return {
      ...EXAMPLE_SHIELD_EVENT,
      event_id: uuidv7(clock.ms),
      ts: new Date(clock.ms - 500 + n).toISOString(),
      request: { method, route, status, latency_ms: 1, ...(fresh === null ? {} : { new_object: fresh }) },
      decision: { ...EXAMPLE_SHIELD_EVENT.decision, limit_rule_id: null, ...answer.decision },
      actor: {
        ip_prefix: `10.0.${network}.0/24`,
        ip_hash: actorHash(a.key, `10.0.${network}.${host}`),
        ...answer.actor,
      },
    };
  };
  /** The answers arrive together, as Shield sends them, `after` ms after the last ones. */
  async function answers(a: App, list: readonly Answer[], after = 1_000): Promise<void> {
    clock.ms += after;
    for (let from = 0; from < list.length; from += 100) {
      const events = list.slice(from, from + 100).map((answer, n) => eventOf(a, answer, n));
      const res = await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)));
      expect(res.status).toBe(202);
    }
    await detector.flush();
  }

  async function incidentsOf(a: App): Promise<Incident[]> {
    const res = await api.app.request(`/v1/incidents?app_id=${a.appId}`, { headers: bearer(admin) });
    return ListIncidentsResponseSchema.parse(await res.json()).incidents;
  }
  const rulesOf = async (a: App) => (await incidentsOf(a)).map(({ rule }) => rule).sort();
  async function detail(incident: Incident | undefined) {
    const res = await api.app.request(`/v1/incidents/${incident?.id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  }
  const reasoned = () => ({ ...bearer(admin), "x-airverse-reason": "Test" });
  async function resolve(incident: Incident | undefined) {
    const init = json({ status: "resolved" }, reasoned());
    expect((await api.app.request(`/v1/incidents/${incident?.id}`, { ...init, method: "PATCH" })).status).toBe(200);
  }

  it("opens one Incident, under its own name, for thirty different orders refused to one client", async () => {
    const a = await app();
    await answers(a, walk(29));
    expect(await incidentsOf(a)).toEqual([]);
    await answers(a, walk(1), MINUTE);
    const [incident, ...more] = await incidentsOf(a);
    expect(more).toEqual([]);
    expect(incident).toMatchObject({
      rule: "enumeration",
      title: "Enumeration",
      severity: "high",
      status: "open",
      ip_prefix: "10.0.0.0/24",
      route: null,
      detection_count: 1,
    });
    expect(alerts.at(-1)).toBe(incident?.id);
    const { detections, evidence, actors } = await detail(incident);
    expect(detections).toHaveLength(1);
    expect(detections[0]).toMatchObject({
      count: 30,
      ip_prefix: "10.0.0.0/24",
      route: `GET ${ORDERS}`,
      networks: null,
    });
    const span = [detections[0]?.window_start, detections[0]?.window_end].map((ts) => Date.parse(ts ?? ""));
    expect((span[1] ?? 0) - (span[0] ?? 0)).toBeGreaterThan(MINUTE - 1_000);
    expect(evidence).toHaveLength(20);
    expect(actors).toEqual([{ ip_hash: actorHash(a.key, "10.0.0.7"), events: 30 }]);
  });

  it("counts different objects, not requests: a page that asks for one deleted job is no walk", async () => {
    const a = await app();
    await answers(a, [...walk(1, { status: 404 }), ...walk(400, { status: 404, fresh: false })]);
    expect(await incidentsOf(a)).toEqual([]);
  });

  it("says nothing for a Shield that does not say what is new, and the old rule goes on", async () => {
    const a = await app();
    await answers(a, walk(200, { status: 404, fresh: null }));
    expect(await incidentsOf(a)).toEqual([]);
    await answers(a, walk(30, { fresh: null }));
    expect(await rulesOf(a)).toEqual(["failed-signin-burst"]);
  });

  it("wants a hundred objects that are missing: a page with forty lost pictures is no walk", async () => {
    const a = await app();
    await answers(a, walk(99, { status: 404 }));
    expect(await incidentsOf(a)).toEqual([]);
    await answers(a, walk(1, { status: 410 }));
    expect(await rulesOf(a)).toEqual(["enumeration"]);
    // Together with the forbidden ones.
    const b = await app();
    await answers(b, [...walk(29), ...walk(70, { status: 404 })]);
    expect(await incidentsOf(b)).toEqual([]);
    await answers(b, walk(1, { status: 404 }));
    expect(await rulesOf(b)).toEqual(["enumeration"]);
    expect((await detail((await incidentsOf(b))[0])).detections[0]?.count).toBe(100);
  });

  it("forgets after five minutes", async () => {
    const a = await app();
    await answers(a, walk(29));
    await answers(a, walk(29), 5 * MINUTE + 1);
    expect(await incidentsOf(a)).toEqual([]);
  });

  it("counts each client and each route by itself", async () => {
    const a = await app();
    await answers(a, [...walk(60, { status: 404 }), ...walk(60, { status: 404, host: 8 })]);
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    await answers(b, [...walk(60, { status: 404 }), ...walk(60, { status: 404, route: "/api/invoices/:id" })]);
    await answers(b, walk(39, { status: 404, method: "DELETE" }));
    expect(await incidentsOf(b)).toEqual([]);
    // Without an actor key there is only the network.
    const c = await app();
    await answers(c, [
      ...walk(60, { status: 404, actor: { ip_hash: null } }),
      ...walk(60, { status: 404, host: 8, actor: { ip_hash: null } }),
    ]);
    expect(await rulesOf(c)).toEqual(["enumeration"]);
    const d = await app();
    await answers(d, walk(200, { actor: { ip_hash: null, ip_prefix: null } }));
    expect(await incidentsOf(d)).toEqual([]);
  });

  it("asks what the client got: half of its objects refused is a walk, less is not", async () => {
    const a = await app();
    await answers(a, [...served(101), ...walk(100, { status: 404 })]);
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    await answers(b, [...served(100), ...walk(100, { status: 404 })]);
    expect(await rulesOf(b)).toEqual(["enumeration"]);
  });

  it("compares clients without an actor hash as one", async () => {
    const nobody = { actor: { ip_hash: null } };
    const a = await app();
    await answers(a, [...served(101, nobody), ...walk(100, { ...gone, ...nobody })]);
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    // Those of the same network that have one are others.
    await answers(b, [...served(101), ...served(99, nobody), ...walk(100, { ...gone, ...nobody })]);
    expect(await rulesOf(b)).toEqual(["enumeration"]);
  });

  it("is not hidden by its own order again and again, by broken requests, or by another route or client", async () => {
    for (const noise of [
      served(300, { fresh: false }),
      served(300, { status: 400 }),
      served(300, { status: 500 }),
      served(300, { route: "/api/products/:id" }),
      served(300, { method: "POST" }),
      served(300, { host: 8 }),
      served(300, { fresh: null }),
    ]) {
      const a = await app();
      await answers(a, [...noise, ...walk(30)]);
      expect(await rulesOf(a), JSON.stringify(noise[0])).toEqual(["enumeration"]);
    }
    // What it got more than five minutes before is over.
    const b = await app();
    await answers(b, served(300));
    await answers(b, walk(30), 6 * MINUTE);
    expect(await rulesOf(b)).toEqual(["enumeration"]);
  });

  /** One request each from so many networks, for an object that is missing. */
  const helpers = (count: number, status = 404) =>
    Array.from({ length: count }, (_, n) => ({ network: 10 + n, status }));
  const gone = { status: 404 };

  it("opens one Incident for a route in an hour where most others are refused as well: the site has moved", async () => {
    const a = await app();
    // With the first of those that walk, ten are refused, and ten are not.
    await answers(a, [...helpers(9), ...others(40, 10, 200)]);
    await answers(a, walk(100, { ...gone, network: 60 }), 40 * MINUTE);
    expect(await rulesOf(a)).toEqual(["enumeration"]);
    // Everybody else who meets the same: no Incident of their own.
    for (let n = 1; n <= 5; n++) await answers(a, walk(100, { ...gone, network: 60 + n }));
    expect(await rulesOf(a)).toEqual(["enumeration"]);
    // On another route they do, and an hour later.
    await answers(a, walk(100, { ...gone, network: 61, route: "/api/invoices/:id" }), MINUTE);
    expect(await rulesOf(a)).toEqual(["enumeration", "enumeration"]);
    await answers(a, helpers(12), 59 * MINUTE);
    await answers(a, walk(100, { ...gone, network: 70 }));
    expect(await rulesOf(a)).toEqual(["enumeration", "enumeration", "enumeration"]);
  });

  it("is not switched off by a handful of helpers, nor by others that walk beside it", async () => {
    // With the first of the two that walk, nine networks are refused: too few to say that a route is broken. And eleven
    // are not most of twenty-three.
    for (const list of [helpers(8), [...helpers(10), ...others(40, 12, 200)]]) {
      const a = await app();
      await answers(a, list);
      await answers(a, walk(100, { ...gone, network: 60 }));
      await answers(a, walk(100, { ...gone, network: 61 }));
      expect(await rulesOf(a), String(list.length)).toEqual(["enumeration", "enumeration"]);
    }
    // Thirty at once: they are most of the networks there, and still they are told of.
    const b = await app();
    for (let round = 0; round < 10; round++) {
      await answers(b, Array.from({ length: 30 }, (_, n) => walk(10, { ...gone, network: 100 + n })).flat());
    }
    expect((await rulesOf(b)).length).toBeGreaterThanOrEqual(1);
    // An hour ago, on another route, the same missing page again, or from the client's own network: no word of others.
    for (const [list, after] of [
      [helpers(12), 61 * MINUTE],
      [helpers(12).map((one) => ({ ...one, route: "/api/old/:id" })), MINUTE],
      [helpers(12).map((one) => ({ ...one, fresh: false })), MINUTE],
      [helpers(12).map((one, n) => ({ ...one, network: 60, host: 50 + n })), MINUTE],
    ] as const) {
      const d = await app();
      await answers(d, list);
      await answers(d, walk(100, { ...gone, network: 60 }), after);
      await answers(d, walk(100, { ...gone, network: 61 }));
      expect(await rulesOf(d), JSON.stringify(list[0])).toEqual(["enumeration", "enumeration"]);
    }
  });

  it("judges another network by most of its objects, not by one dead link", async () => {
    const a = await app();
    const oneDeadLink = Array.from({ length: 12 }, (_, n) => [
      { network: 10 + n, status: 404 },
      { network: 10 + n, status: 200 },
    ]).flat();
    await answers(a, oneDeadLink);
    await answers(a, walk(100, { ...gone, network: 60 }));
    await answers(a, walk(100, { ...gone, network: 61 }));
    expect(await rulesOf(a)).toEqual(["enumeration", "enumeration"]);
  });

  it("tells no less than before: a burst of 403 that is no walk is still a failed sign-in burst", async () => {
    const a = await app();
    await answers(a, [...served(31), ...walk(30)]);
    expect(await rulesOf(a)).toEqual(["failed-signin-burst"]);
    const b = await app();
    // A route that refuses everybody, of which one Incident tells already.
    await answers(b, helpers(12, 403));
    await answers(b, walk(30, { network: 60 }));
    await answers(b, walk(30, { network: 61 }));
    expect(await rulesOf(b)).toEqual(["enumeration", "failed-signin-burst"]);
  });

  it("gives a burst its right name when it is mostly a walk", async () => {
    // Twenty orders of others after ten wrong passwords: too few for the new rule, enough for the old one.
    const a = await app();
    await answers(a, [...wrongPassword(10), ...walk(20)]);
    const [incident, ...more] = await incidentsOf(a);
    expect([incident?.rule, more]).toEqual(["enumeration", []]);
    expect((await detail(incident)).detections[0]).toMatchObject({ count: 20, route: `GET ${ORDERS}` });
    // It walks on: the same Incident.
    await answers(a, walk(60));
    expect(await rulesOf(a)).toEqual(["enumeration"]);
    const b = await app();
    await answers(b, [...wrongPassword(16), ...walk(14)]);
    expect(await rulesOf(b)).toEqual(["failed-signin-burst"]);
    // Two routes, fifteen each: the greater part of one client's walk names it.
    const c = await app();
    await answers(c, [...walk(15), ...walk(15, { route: "/api/invoices/:id" })]);
    expect(await rulesOf(c)).toEqual(["enumeration"]);
    // Many clients of one network with a few each are no walk of one of them.
    const d = await app();
    await answers(d, Array.from({ length: 6 }, (_, n) => walk(5, { host: 20 + n })).flat());
    expect(await rulesOf(d)).toEqual(["failed-signin-burst"]);
  });

  it("keeps one Incident while the walk goes on, with a Detection a minute at most", async () => {
    const a = await app();
    const before = alerts.length;
    for (let second = 0; second < 300; second += 10) await answers(a, walk(20), 10_000);
    const [incident, ...more] = await incidentsOf(a);
    expect([incident?.rule, more]).toEqual(["enumeration", []]);
    expect(alerts.length).toBe(before + 1);
    expect(incident?.detection_count).toBeGreaterThanOrEqual(3);
    expect(incident?.detection_count).toBeLessThanOrEqual(5);
    expect(Date.parse(incident?.last_seen ?? "")).toBeGreaterThan(clock.ms - 90_000);
    // Resolved: what it does next opens another one, by its right name.
    await resolve(incident);
    for (let second = 0; second < 120; second += 10) await answers(a, walk(20), 10_000);
    expect(await rulesOf(a)).toEqual(["enumeration", "enumeration"]);
  });

  it("walks over several routes in one Incident that names each", async () => {
    const a = await app();
    await answers(a, walk(30));
    await answers(a, walk(100, { status: 404, route: "/api/invoices/:id", method: "HEAD" }));
    // Not walked: it is no evidence.
    await answers(a, walk(5, { status: 404, route: "/api/products/:id" }));
    const [incident, ...more] = await incidentsOf(a);
    expect(more).toEqual([]);
    const { detections, evidence, actors } = await detail(incident);
    expect(detections.map(({ route, count }) => [route, count])).toEqual([
      ["HEAD /api/invoices/:id", 100],
      [`GET ${ORDERS}`, 30],
    ]);
    expect(new Set(evidence.map((event) => event.request.route))).toEqual(new Set(["/api/invoices/:id"]));
    expect(actors[0]?.events).toBe(130);
  });

  it("asks again soon when it was no walk: a minute of walking does not pass unseen", async () => {
    const a = await app();
    await answers(a, served(101));
    // A hundred orders of others a second, for nearly a minute, and gone.
    for (let second = 0; second < 56; second++) await answers(a, walk(100, gone));
    expect(await rulesOf(a)).toEqual(["enumeration"]);
    // One that goes on getting what it asks for is asked about less and less: after 10, 20, 40 and 60 seconds.
    const b = await app();
    await answers(b, served(400));
    reads = 0;
    for (let n = 0; n < 48; n++) await answers(b, [...served(20), ...walk(20, gone)], 5_000);
    // No walk. That it got 1,360 orders within an hour is told by the rule for that (slice 37).
    expect(await rulesOf(b)).toEqual(["scraping"]);
    expect(reads).toBeGreaterThanOrEqual(3);
    expect(reads).toBeLessThanOrEqual(6 + 1);
  });

  it("asks once in ten seconds how others fared, however many addresses walk", async () => {
    const a = await app();
    await answers(a, others(100, 30, 200));
    readsOfOthers = 0;
    await answers(a, Array.from({ length: 12 }, (_, n) => walk(30, { network: 10 + n })).flat());
    expect(await rulesOf(a)).toEqual(Array.from({ length: 12 }, () => "enumeration"));
    expect(readsOfOthers).toBe(1);
    // Nor however many routes; another App is asked about by itself.
    await answers(a, walk(30, { network: 40, route: "/api/invoices/:id" }), 100);
    expect(await rulesOf(a)).toHaveLength(13);
    expect(readsOfOthers).toBe(1);
    const b = await app();
    await answers(b, walk(30));
    expect(readsOfOthers).toBe(2);
  });

  it("does not go by an old answer when a site breaks", async () => {
    const a = await app();
    await answers(a, walk(100, gone));
    expect(await incidentsOf(a)).toHaveLength(1);
    await answers(a, helpers(12), SHARED_MS - 2_000);
    // What was read eight seconds ago still counts, …
    await answers(a, walk(100, { ...gone, network: 40 }), 1_999);
    expect(await incidentsOf(a)).toHaveLength(2);
    // … and what was read ten seconds ago no more.
    await answers(a, walk(100, { ...gone, network: 41 }), 1);
    expect(await incidentsOf(a)).toHaveLength(2);
  });

  it("tells of a burst under its old name when it cannot find out whether it was a walk", async () => {
    const a = await app();
    broken = true;
    try {
      await answers(a, [...wrongPassword(10), ...walk(20)]);
    } finally {
      broken = false;
    }
    expect(await rulesOf(a)).toEqual(["failed-signin-burst"]);
    // And the walk by its own as soon as it can.
    await answers(a, walk(30), SHARED_MS);
    expect(await rulesOf(a)).toEqual(["enumeration", "failed-signin-burst"]);
  });

  it("does not lose who guesses passwords beside a walk from the same network", async () => {
    const a = await app();
    const both = Array.from({ length: 450 }, () => [...walk(1), ...wrongPassword(1, { host: 9 })]).flat();
    for (let from = 0; from < both.length; from += 60) await answers(a, both.slice(from, from + 60), 5_000);
    const incidents = await incidentsOf(a);
    expect(incidents.map(({ rule }) => rule).sort()).toEqual(["enumeration", "failed-signin-burst"]);
    const burst = await detail(incidents.find(({ rule }) => rule === "failed-signin-burst"));
    expect(burst.actors.map(({ ip_hash }) => ip_hash)).toContain(actorHash(a.key, "10.0.0.9"));
  });

  it("opens an Incident again after the last one was resolved, also for a burst that is only half a walk", async () => {
    const a = await app();
    await answers(a, walk(30));
    await resolve((await incidentsOf(a))[0]);
    await answers(a, [...walk(15), ...wrongPassword(15)]);
    const incidents = await incidentsOf(a);
    expect(incidents.map(({ rule, status }) => [rule, status]).sort()).toEqual([
      ["enumeration", "open"],
      ["enumeration", "resolved"],
    ]);
  });

  it("takes a burst for told only by a Detection of its network, its route and the last five minutes", async () => {
    const half = (over: Answer) => [...walk(20, over), ...wrongPassword(10, { network: over.network ?? 0 })];
    for (const [over, after, detections] of [
      // The same network and route: nothing new.
      [{}, MINUTE, [1]],
      [{ route: "/api/invoices/:id" }, MINUTE, [2]],
      [{ network: 5 }, MINUTE, [1, 1]],
      [{}, 5 * MINUTE + 1_000, [2]],
    ] as const) {
      const a = await app();
      await answers(a, walk(30));
      await answers(a, half(over), after);
      const incidents = await incidentsOf(a);
      expect(
        incidents.map((incident) => incident.detection_count),
        JSON.stringify([over, after]),
      ).toEqual(detections);
      expect(new Set(incidents.map(({ rule }) => rule))).toEqual(new Set(["enumeration"]));
    }
  });

  it("looks at one Environment only", async () => {
    const a = await app();
    const generated = generateKey("shield", "staging");
    await api.db.tx({ organizationId }, (q) =>
      insertKey(q, {
        id: newId("key"),
        organizationId,
        kind: "shield",
        appId: a.appId,
        environment: "staging",
        generated,
      }),
    );
    const staging = { a, b: { ...a, key: generated.key } };
    // What the client got, and how others fared, in staging says nothing about production.
    const me = { actor: { ip_prefix: "10.0.0.0/24", ip_hash: "iph_00000000000000000000000000000001" } };
    await answers(staging.b, [...served(300, me), ...helpers(12)]);
    await answers(staging.a, walk(100, { ...gone, ...me }));
    await answers(staging.a, walk(100, { ...gone, network: 61 }));
    expect(await rulesOf(staging.a)).toEqual(["enumeration", "enumeration"]);
  });

  it("keeps the other rules counting under a flood of missing objects, and a walk under a flood of one network", async () => {
    startDetector({ maxKeysPerOrg: 20 });
    try {
      const flood = (over: Answer = {}) =>
        Array.from({ length: 60 }, (_, n) => ({ ...gone, network: 200, host: n, ...over }));
      const a = await app();
      for (let n = 0; n < 30; n++) await answers(a, [...wrongPassword(1, { network: 1 }), ...flood()], 5_000);
      expect(await rulesOf(a)).toEqual(["failed-signin-burst"]);
      const b = await app();
      for (let n = 0; n < 50; n++) await answers(b, [...walk(2, { ...gone, network: 1 }), ...flood()], 5_000);
      expect(await rulesOf(b)).toEqual(["enumeration"]);
    } finally {
      startDetector();
    }
  });

  it("asks again after a read that failed", async () => {
    let fails = true;
    const q = {
      query: <R>(sql: string) => {
        if (!sql.includes(`LIMIT ${OTHERS_EVENTS}`))
          return Promise.resolve({ rows: [{ refused: 30, served: 0 }] as R[] });
        return fails ? Promise.reject(new Error("gone")) : Promise.resolve({ rows: [] as R[] });
      },
    };
    const isWalk = createWalkCheck();
    const at = new Date(T0);
    const look = () =>
      isWalk(
        q,
        { appId: "a", environment: "production", ipPrefix: "10.0.0.0/24", ipHash: null, route: "GET /:id" },
        at,
        at,
        at,
      );
    await expect(Promise.all([look(), look()])).rejects.toThrow("gone");
    fails = false;
    expect(await look()).toBe(true);
  });

  it("leaves out what Shield answered itself, and what a login protection counts", async () => {
    const a = await app();
    await answers(a, walk(19, { decision: { action: "block", mode: "enforce", rule_id: RULE_ID } }));
    await answers(a, walk(29));
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    await answers(b, walk(49, { decision: { limit_rule_id: RULE_ID } }));
    expect(await incidentsOf(b)).toEqual([]);
    await answers(b, walk(1, { decision: { limit_rule_id: RULE_ID } }));
    expect(await rulesOf(b)).toEqual(["credential-stuffing"]);
    // That protection does not count a 404.
    const c = await app();
    await answers(c, walk(100, { status: 404, decision: { limit_rule_id: RULE_ID } }));
    expect(await rulesOf(c)).toEqual(["enumeration"]);
    // A Rule in monitor changes nothing: the app answered.
    const d = await app();
    await answers(d, walk(30, { decision: { action: "block", mode: "monitor", rule_id: RULE_ID } }));
    expect(await rulesOf(d)).toEqual(["enumeration"]);
  });

  it("lets the client and its network be blocked from the Incident", async () => {
    const a = await app();
    await answers(a, walk(30));
    const [incident] = await incidentsOf(a);
    const block = (target: unknown, more = {}) =>
      api.app.request(
        `/v1/incidents/${incident?.id}/containments`,
        json({ target, ttl_s: 3_600, ...more }, reasoned()),
      );
    const actor = await block({ kind: "actor", ip_hash: actorHash(a.key, "10.0.0.7") });
    expect(actor.status).toBe(201);
    const network = await block({ kind: "prefix" }, { confirm_prefix: "10.0.0.0/24" });
    expect(network.status).toBe(201);
  });

  it("means the same in the Detector and in the evidence", async () => {
    const a = await app();
    const decisions: Partial<ShieldEvent["decision"]>[] = [
      {},
      { action: "block", mode: "enforce", rule_id: RULE_ID },
      { action: "block", mode: "monitor", rule_id: RULE_ID },
      { action: "throttle", mode: "monitor", rule_id: RULE_ID },
      { action: "throttle", mode: "enforce", rule_id: RULE_ID },
      { limit_rule_id: RULE_ID },
    ];
    const all = [200, 302, 400, 401, 403, 404, 410, 429, 500].flatMap((status) =>
      [true, false, null].flatMap((fresh) =>
        decisions.flatMap((decision) => [ORDERS, "/other/:id"].map((route) => ({ status, fresh, decision, route }))),
      ),
    );
    clock.ms += MINUTE;
    const events = all.map((answer, n) => eventOf(a, answer, n));
    for (let from = 0; from < events.length; from += 100) {
      const body = batchOf(events.slice(from, from + 100));
      expect((await api.app.request("/v1/events", json(body, bearer(a.key)))).status).toBe(202);
    }
    await detector.flush();
    await api.db.tx({ organizationId }, async (q) => {
      // Any Incident of the App with a Detection on the first route.
      await q.query(
        `INSERT INTO incidents (id, organization_id, app_id, environment, rule, severity, title, status, ip_prefix,
           first_seen, last_seen, detection_count, created_at, updated_at)
         VALUES ('inc_00000000000000000000aaaa', $1, $2, 'development', 'enumeration', 'high', 'Enumeration', 'resolved',
           '10.0.0.0/24', now(), now(), 1, now(), now())`,
        [organizationId, a.appId],
      );
      await q.query(
        `INSERT INTO detections (id, organization_id, incident_id, app_id, environment, rule, ip_prefix, count,
           window_start, window_end, detected_at, route)
         VALUES ('dtc_00000000000000000000aaaa', $1, 'inc_00000000000000000000aaaa', $2, 'development', 'enumeration',
           '10.0.0.0/24', 30, now(), now(), now(), $3)`,
        [organizationId, a.appId, `GET ${ORDERS}`],
      );
      const { rows } = await q.query<{ event_id: string }>(
        `SELECT event_id FROM events WHERE app_id = $1 AND ${ruleConditionSql("enumeration", "$2")}`,
        [a.appId, "inc_00000000000000000000aaaa"],
      );
      const stored = (event: ShieldEvent): StoredEvent => ({
        ...event,
        organization_id: organizationId,
        app_id: a.appId,
        environment: "development",
        received_at: now().toISOString(),
      });
      const counted = events.filter(
        (event) =>
          event.request.route === ORDERS && matchingRules(stored(event)).some((rule) => rule.key === "enumeration"),
      );
      expect(counted.map((event) => [event.request.status, event.request.new_object])).not.toEqual([]);
      expect(rows.map((row) => row.event_id).sort()).toEqual(counted.map((event) => event.event_id).sort());
    });
  });

  it("holds the tables to the rule: a route on the Detection, none on the Incident", async () => {
    const a = await app();
    const insert = (over: {
      rule?: string;
      prefix?: string | null;
      incidentRoute?: string;
      route?: string | null;
      networks?: number;
    }) =>
      api.db
        .tx({ organizationId }, async (q) => {
          const { rule = "enumeration", prefix = "10.0.0.0/24", incidentRoute = null, route = "GET /x/:id" } = over;
          await q.query(
            `INSERT INTO incidents (id, organization_id, app_id, environment, rule, severity, title, status, ip_prefix,
               first_seen, last_seen, detection_count, created_at, updated_at, route)
             VALUES ('inc_00000000000000000000bbbb', $1, $2, 'development', $3, 'high', 'x', 'open', $4, now(), now(), 1,
               now(), now(), $5)`,
            [organizationId, a.appId, rule, prefix, incidentRoute],
          );
          await q.query(
            `INSERT INTO detections (id, organization_id, incident_id, app_id, environment, rule, ip_prefix, count,
               window_start, window_end, detected_at, route, networks)
             VALUES ('dtc_00000000000000000000bbbb', $1, 'inc_00000000000000000000bbbb', $2, 'development', $3, $4, 30,
               now(), now(), now(), $5, $6)`,
            [organizationId, a.appId, rule, prefix, route, over.networks ?? null],
          );
          throw new Error("accepted");
        })
        .catch((error: { code?: string; message: string }) => error.code ?? error.message);
    expect(await insert({})).toBe("accepted");
    expect(await insert({ rule: "blocked-burst", route: null })).toBe("accepted");
    const refused = "23514";
    expect(await insert({ incidentRoute: "GET /x/:id" })).toBe(refused);
    expect(await insert({ prefix: null })).toBe(refused);
    expect(await insert({ route: null })).toBe(refused);
    expect(await insert({ networks: 3 })).toBe(refused);
    expect(await insert({ rule: "blocked-burst" })).toBe(refused);
  });
});
