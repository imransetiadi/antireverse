import {
  EXAMPLE_SHIELD_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  type ShieldEvent,
} from "@antireverse/protocol";
import { actorHash } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Db } from "../src/db/db.ts";
import { CRAWLER_NETWORKS, isCrawlerNetwork } from "../src/detect/crawlers.ts";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { createReadingCheck, USUAL_SQL } from "../src/detect/reading.ts";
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

// Slice 37, D-291: one client reads far more different objects of a route than others do. Events go through ingest, as
// Shield sends them.

const T0 = Date.parse("2026-12-22T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const PRODUCTS = "/api/products/:id";

interface App {
  appId: string;
  key: string;
}
interface Read {
  /** The third part of the address: another network each. */
  network?: number;
  /** The last part of the address. */
  host?: number;
  status?: number;
  /** `null`: the Event does not say. */
  fresh?: boolean | null;
  /** The tag of the object. Default: another one each time. */
  object?: number | null;
  /** So long before the others of its batch it happened, in milliseconds. */
  earlier?: number;
  route?: string;
  method?: ShieldEvent["request"]["method"];
  actor?: Partial<ShieldEvent["actor"]>;
}
/** So many different objects that one client got. */
const reads = (count: number, over: Read = {}): Read[] => Array.from({ length: count }, () => ({ ...over }));
/** So many clients, each from a network of its own, that got `each` objects. */
const visitors = (clients: number, each: number, over: Read = {}, from = 100): Read[] =>
  Array.from({ length: clients }, (_, n) => reads(each, { network: from + n, ...over })).flat();

describe("Scraping", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: (() => void) | undefined;
  let startDetector: (bounds?: { maxKeys?: number; maxKeysPerOrg?: number }) => void;
  let admin: string;
  /** Transactions of the Detector, and how often it read what others got. */
  let transactions = 0;
  let readsOfUsual = 0;
  let broken = false;
  /** What the Detector's transactions wait for, and how many were open at once. */
  let held: Promise<void> | undefined;
  let openNow = 0;
  let openAtMost = 0;
  let objects = 0;
  const warnings: string[] = [];

  beforeAll(async () => {
    api = await makeTestApi({ now });
    const counting: Db = {
      tx: (scope, fn) => {
        transactions++;
        openAtMost = Math.max(openAtMost, ++openNow);
        const run = () =>
          api.db.tx(scope, (q) =>
            fn({
              query: (sql, params) => {
                if (sql === USUAL_SQL) {
                  readsOfUsual++;
                  if (broken) return Promise.reject(new Error("injected 10.0.0.7"));
                }
                return q.query(sql, params);
              },
            }),
          );
        return (held === undefined ? run() : held.then(run)).finally(() => openNow--);
      },
      close: () => Promise.resolve(),
    };
    startDetector = (bounds) => {
      stop?.();
      const logger = { info: () => {}, warn: (text: string) => void warnings.push(text), error: () => {} };
      detector = createDetector({
        db: counting,
        bus: api.bus,
        notifier: { incidentOpened: () => {} },
        now,
        logger: logger as never,
        ...bounds,
      });
      stop = detector.start();
    };
    startDetector();
    admin = (await createOrganization(api, "Organization")).admin_key.key;
  });
  afterAll(async () => {
    stop?.();
    await api.close();
  });

  async function app(): Promise<App> {
    clock.ms += 9 * 24 * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }
  const eventOf = (a: App, read: Read, n: number): ShieldEvent => {
    const { network = 0, host = 7, status = 200, fresh = true, route = PRODUCTS, method = "GET", earlier = 0 } = read;
    const tag = read.object === undefined ? objects++ % 65_536 : read.object;
    return {
      ...EXAMPLE_SHIELD_EVENT,
      event_id: uuidv7(clock.ms),
      ts: new Date(clock.ms - 500 + n - earlier).toISOString(),
      request: {
        method,
        route,
        status,
        latency_ms: 1,
        ...(fresh === null ? {} : { new_object: fresh }),
        ...(fresh !== true || tag === null ? {} : { object_tag: tag }),
      },
      decision: { ...EXAMPLE_SHIELD_EVENT.decision, limit_rule_id: null },
      actor: {
        ip_prefix: `10.0.${network}.0/24`,
        ip_hash: actorHash(a.key, `10.0.${network}.${host}`),
        ...read.actor,
      },
    };
  };
  /** The answers arrive together, `after` ms after the last ones. */
  async function got(a: App, list: readonly Read[], after = 1_000): Promise<void> {
    clock.ms += after;
    for (let from = 0; from < list.length; from += 100) {
      const events = list.slice(from, from + 100).map((read, n) => eventOf(a, read, n));
      const res = await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)));
      expect(res.status).toBe(202);
    }
    await detector.flush();
  }
  /** An App whose clients got three objects each, more than an hour ago. */
  async function shop(...earlier: Read[][]): Promise<App> {
    const a = await app();
    await got(a, earlier.length === 0 ? visitors(20, 3) : earlier.flat());
    clock.ms += 61 * MINUTE;
    return a;
  }

  /** Stores what so many networks got, one object each time, up to an hour and a second ago. */
  const store = (a: App, { networks, each, everyMs }: { networks: number; each: number; everyMs: number }) =>
    api.db.owner(async (q) => {
      const { rows } = await q.query(
        "SELECT organization_id, environment, payload FROM events WHERE app_id = $1 LIMIT 1",
        [a.appId],
      );
      const { organization_id, environment, payload } = rows[0] as Record<string, unknown>;
      await q.query(
        `INSERT INTO events (organization_id, event_id, app_id, environment, ts, received_at, type, given_route, payload)
         SELECT $1, gen_random_uuid(), $2, $3, at, at, 'request.decision', 'GET ${PRODUCTS}',
           jsonb_set(jsonb_set($4::jsonb, '{actor,ip_prefix}', to_jsonb('11.' || (n / 250) || '.' || (n % 250) || '.0/24')),
             '{actor,ip_hash}', to_jsonb('iph_' || md5(n::text)))
             || jsonb_build_object('request', $4::jsonb->'request' || jsonb_build_object('object_tag', time))
         FROM (SELECT n, time, $5::timestamptz - time * $8::int * interval '1 ms' - n * interval '1 ms' AS at
           FROM generate_series(1, $6::int) AS n, generate_series(0, $7::int - 1) AS time) AS given`,
        [
          organization_id,
          a.appId,
          environment,
          payload,
          new Date(clock.ms - HOUR - 1_000).toISOString(),
          networks,
          each,
          everyMs,
        ],
      );
    });
  const eventRow = async (a: App) => {
    const { rows } = await api.db.owner((q) =>
      q.query(
        "SELECT organization_id, environment FROM events WHERE app_id = $1 AND environment <> 'staging' LIMIT 1",
        [a.appId],
      ),
    );
    return rows[0] as { organization_id: string; environment: string };
  };
  const environmentOf = async (a: App) => (await eventRow(a)).environment;
  const organizationOf = async (a: App) => (await eventRow(a)).organization_id;

  async function incidentsOf(a: App): Promise<Incident[]> {
    const res = await api.app.request(`/v1/incidents?app_id=${a.appId}`, { headers: bearer(admin) });
    return ListIncidentsResponseSchema.parse(await res.json()).incidents;
  }
  const rulesOf = async (a: App) => (await incidentsOf(a)).map(({ rule }) => rule).sort();
  async function detail(incident: Incident | undefined) {
    const res = await api.app.request(`/v1/incidents/${incident?.id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  }
  async function resolve(incident: Incident | undefined) {
    const init = json({ status: "resolved" }, { ...bearer(admin), "x-airverse-reason": "Test" });
    expect((await api.app.request(`/v1/incidents/${incident?.id}`, { ...init, method: "PATCH" })).status).toBe(200);
  }
  async function allow(cidr: string, appId?: string): Promise<string> {
    const body = { cidr, note: "Partner", ...(appId === undefined ? {} : { app_id: appId }) };
    const res = await api.app.request("/v1/allowlist", json(body, { ...bearer(admin), "x-airverse-reason": "Test" }));
    expect(res.status, await res.clone().text()).toBe(201);
    return ((await res.json()) as { entry: { id: string } }).entry.id;
  }

  it("opens one Incident for a client that got three hundred different products within an hour", async () => {
    const a = await shop();
    await got(a, reads(299));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1), 40 * MINUTE);
    const [incident, ...more] = await incidentsOf(a);
    expect(more).toEqual([]);
    expect(incident).toMatchObject({
      rule: "scraping",
      title: "Scraping",
      severity: "high",
      status: "open",
      ip_prefix: "10.0.0.0/24",
      route: null,
      detection_count: 1,
    });
    const { detections, evidence, actors } = await detail(incident);
    expect(detections).toHaveLength(1);
    expect(detections[0]).toMatchObject({ count: 300, route: `GET ${PRODUCTS}`, networks: null });
    const span = [detections[0]?.window_start, detections[0]?.window_end].map((ts) => Date.parse(ts ?? ""));
    expect((span[1] ?? 0) - (span[0] ?? 0)).toBeGreaterThanOrEqual(40 * MINUTE);
    expect(evidence).toHaveLength(20);
    expect(evidence.every((event) => event.request.route === PRODUCTS)).toBe(true);
    expect(actors).toEqual([{ ip_hash: actorHash(a.key, "10.0.0.7"), events: 300 }]);
  });

  it("counts what the app gave, and nothing else", async () => {
    const a = await shop();
    await got(a, [
      ...reads(400, { fresh: false }),
      ...reads(400, { fresh: null }),
      ...reads(400, { object: null }),
      ...reads(400, { method: "POST" }),
      ...reads(400, { status: 304 }),
      ...reads(400, { status: 302 }),
      ...reads(400, { status: 500 }),
      ...reads(400, { actor: { ip_prefix: null, ip_hash: null } }),
      ...reads(299),
    ]);
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1, { status: 206 }));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    expect((await detail((await incidentsOf(a))[0])).evidence).toHaveLength(20);
  });

  it("counts each client and each route by itself, and forgets after an hour", async () => {
    const a = await shop();
    await got(a, [...reads(200), ...reads(200, { host: 8 }), ...reads(200, { route: "/api/articles/:id" })]);
    await got(a, reads(200), 61 * MINUTE);
    expect(await incidentsOf(a)).toEqual([]);
    // Without an actor key there is only the network.
    const b = await shop();
    const nobody = { actor: { ip_hash: null } };
    await got(b, [...reads(150, nobody), ...reads(150, { host: 8, ...nobody })]);
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("finds a slow one: six a minute", async () => {
    const a = await shop();
    for (let minute = 0; minute < 49; minute++) await got(a, reads(6), MINUTE);
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(6), MINUTE);
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("counts an object once, however often the client gets it and whichever process answers", async () => {
    const a = await shop();
    // A screen on a wall: forty tiles, each new again to some process of the customer's every minute.
    const page = Array.from({ length: 40 }, (_, n): Read => ({ object: n }));
    for (let minute = 0; minute < 70; minute++) await got(a, page, MINUTE);
    expect(await incidentsOf(a)).toEqual([]);
    const others = (from: number, count: number) =>
      Array.from({ length: count }, (_, n): Read => ({ object: 1_000 + from + n }));
    await got(a, others(0, 259));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, others(259, 1));
    const { detections } = await detail((await incidentsOf(a))[0]);
    expect(detections.map(({ count }) => count)).toEqual([300]);
  });

  it("counts by the time it happened: ten hours that arrive together are ten hours", async () => {
    const a = await shop();
    const hours = Array.from({ length: 10 }, (_, n) => reads(290, { earlier: (10 - n) * 61 * MINUTE })).flat();
    await got(a, hours);
    expect(await incidentsOf(a)).toEqual([]);
    // In any order: what is older than an hour counts no more, what is not does.
    await got(a, reads(299));
    await got(a, reads(10, { earlier: 2 * HOUR }));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1, { earlier: 50 * MINUTE }));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // A clock that runs ahead does not make the past long ago.
    const b = await shop();
    await got(b, reads(150, { earlier: -5 * HOUR }));
    await got(b, reads(150));
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("wants a hundred times what half of the networks stay under on the route", async () => {
    const a = await shop(visitors(20, 5));
    await got(a, reads(499));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // Another route of the same App has a measure of its own.
    const b = await shop(visitors(20, 5), visitors(20, 3, { route: "/api/articles/:id" }));
    await got(b, reads(300, { route: "/api/articles/:id" }));
    expect(await rulesOf(b)).toEqual(["scraping"]);
    // Five in each of three hours are five.
    const c = await app();
    for (let hour = 0; hour < 3; hour++) await got(c, visitors(20, 5), HOUR);
    await got(c, reads(499), 61 * MINUTE);
    expect(await incidentsOf(c)).toEqual([]);
    await got(c, reads(1));
    expect(await rulesOf(c)).toEqual(["scraping"]);
  });

  it("cannot be made to want more by fewer than half of the networks", async () => {
    const a = await shop(visitors(11, 3), visitors(9, 299, {}, 200));
    await got(a, reads(300));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // Step by step neither: what the first got is no measure for the second.
    await got(a, reads(2_900, { network: 1 }), 61 * MINUTE);
    expect(await rulesOf(a)).toEqual(["scraping", "scraping"]);
    // Sixty clients of one network are one network.
    const crowd = Array.from({ length: 60 }, (_, host) => reads(100, { network: 9, host })).flat();
    const b = await shop(visitors(20, 3), crowd);
    await got(b, reads(300));
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("goes quiet where everybody reads that much, those it told of included", async () => {
    const a = await shop();
    await got(a, visitors(21, 300, {}, 200));
    expect(await incidentsOf(a)).toHaveLength(21);
    clock.ms += 61 * MINUTE;
    await got(a, reads(2_000));
    expect(await incidentsOf(a)).toHaveLength(21);
  });

  it("takes twenty networks to go by: those before, or else those until now", async () => {
    const a = await app();
    await got(a, visitors(20, 5));
    await got(a, reads(499));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // With fewer it wants three thousand objects.
    const b = await shop(visitors(18, 3));
    await got(b, reads(2_999));
    expect(await incidentsOf(b)).toEqual([]);
    await got(b, reads(1));
    expect(await rulesOf(b)).toEqual(["scraping"]);
    // Where nobody was at all, too: neither what it got itself nor who reads beside it is a measure.
    const c = await app();
    await got(c, [...visitors(4, 200), ...reads(2_999)]);
    expect(await incidentsOf(c)).toEqual([]);
    await got(c, reads(1));
    expect(await rulesOf(c)).toEqual(["scraping"]);
    // And more where the few that came before got a lot.
    const d = await shop(visitors(3, 50));
    await got(d, reads(4_999));
    expect(await incidentsOf(d)).toEqual([]);
    await got(d, reads(1));
    expect(await rulesOf(d)).toEqual(["scraping"]);
  });

  it("finds ten thousand too many on any route", async () => {
    const a = await shop(visitors(20, 150));
    await got(a, reads(9_999));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1));
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("sees a short time of a very busy route for what it is", async () => {
    const a = await shop();
    // Five thousand visitors that got one piece a minute, for eleven minutes: the newest 50,000 are ten minutes of it.
    await store(a, { networks: 5_000, each: 11, everyMs: MINUTE });
    await got(a, reads(1_500));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(5_500));
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("compares only with the same App, Environment and route, also for those who ask at the same time", async () => {
    const [one, other] = [await shop(), await shop()];
    // Of one the same hour as of the other.
    await got(one, visitors(20, 3));
    await got(other, visitors(20, 20));
    await got(one, visitors(20, 40, { route: "/api/articles/:id" }));
    const staging = visitors(20, 60, { route: "/api/tests/:id" });
    await got(one, staging);
    await api.db.owner((q) =>
      q.query("UPDATE events SET environment = 'staging' WHERE app_id = $1 AND payload->'request'->>'route' = $2", [
        one.appId,
        "/api/tests/:id",
      ]),
    );
    clock.ms += 61 * MINUTE;
    const check = createReadingCheck(api.db);
    const organizationId = await organizationOf(one);
    const needed = (a: App, environment: string, route: string) =>
      check(organizationId, { appId: a.appId, environment: environment as "production", route: `GET ${route}` }, now());
    const environment = await environmentOf(one);
    expect(await needed(one, environment, PRODUCTS)).toBe(300);
    expect(await needed(other, environment, PRODUCTS)).toBe(2_000);
    expect(await needed(one, environment, "/api/articles/:id")).toBe(4_000);
    expect(await needed(one, "staging", "/api/tests/:id")).toBe(6_000);
    expect(await needed(one, environment, "/api/tests/:id")).toBe(3_000);
    expect(await needed(one, "staging", PRODUCTS)).toBe(3_000);
  });

  it("reads what is usual through an index of its own, as the user that every request runs as", async () => {
    const a = await shop();
    await got(a, reads(5, { status: 404 }));
    const { organization_id: organizationId, environment } = await eventRow(a);
    await api.db.owner((q) => q.query("ANALYZE events"));
    const plan = await api.db.tx({ organizationId }, async (q) => {
      await q.query("SET LOCAL enable_seqscan = off");
      const values = [a.appId, environment, `GET ${PRODUCTS}`, now().toISOString(), now().toISOString()];
      const text = values.reduce((sql, value, n) => sql.replaceAll(`$${n + 1}`, `'${value}'`), USUAL_SQL);
      const { rows } = await q.query<Record<string, string>>(`EXPLAIN ${text}`);
      return rows.map((row) => Object.values(row)[0]).join("\n");
    });
    expect(plan).toContain("Index Scan using events_given");
    // The route is found in the index, not looked for in the Events; and the newest come first without sorting.
    expect(plan).toMatch(/Index Cond: .*given_route = /);
    expect(plan).not.toMatch(/Sort Key: events\.received_at/);
    const { rows } = await api.db.owner((q) =>
      q.query("SELECT given_route, count(*)::int AS events FROM events WHERE app_id = $1 GROUP BY 1 ORDER BY 1", [
        a.appId,
      ]),
    );
    expect(rows).toEqual([
      { given_route: `GET ${PRODUCTS}`, events: 60 },
      { given_route: null, events: 5 },
    ]);
  });

  it("opens none for the crawlers that Google and Bing publish", async () => {
    const a = await shop();
    for (const ip_prefix of ["66.249.66.0/24", "157.55.39.0/24", "2001:4860:4801::/48"]) {
      expect(isCrawlerNetwork(ip_prefix), ip_prefix).toBe(true);
      const before = transactions;
      await got(a, reads(300, { actor: { ip_prefix, ip_hash: null } }));
      expect(transactions).toBe(before);
    }
    expect(await incidentsOf(a)).toEqual([]);
    // Microsoft rents out the rest of this network.
    expect(isCrawlerNetwork("13.67.10.0/24")).toBe(false);
    expect(CRAWLER_NETWORKS.size).toBeGreaterThan(20);
    await got(a, reads(300, { actor: { ip_prefix: "13.67.10.0/24", ip_hash: null } }));
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("opens none for a network on the allowlist, for the App or the Organization, and does again once it is off", async () => {
    const a = await shop();
    await allow("10.0.0.7/32", a.appId);
    await got(a, reads(400));
    expect(await incidentsOf(a)).toEqual([]);
    // Another App's entry says nothing about this one.
    const b = await shop();
    await got(b, reads(300));
    expect(await rulesOf(b)).toEqual(["scraping"]);
    const c = await shop();
    const id = await allow("10.0.40.0/22");
    await got(c, reads(400, { network: 41 }));
    expect(await incidentsOf(c)).toEqual([]);
    const init = { method: "DELETE", headers: { ...bearer(admin), "x-airverse-reason": "Test" } };
    expect((await api.app.request(`/v1/allowlist/${id}`, init)).status).toBeLessThan(300);
    await got(c, reads(1, { network: 41 }), 10 * MINUTE);
    expect(await rulesOf(c)).toEqual(["scraping"]);
  });

  it("adds a Detection in ten minutes at most while the client goes on, about what it got since", async () => {
    const a = await shop();
    await got(a, reads(300));
    for (let minute = 0; minute < 9; minute++) await got(a, reads(100), MINUTE);
    expect((await incidentsOf(a))[0]?.detection_count).toBe(1);
    await got(a, reads(100), MINUTE);
    const [incident, ...more] = await incidentsOf(a);
    expect(more).toEqual([]);
    expect(incident?.detection_count).toBe(2);
    expect((await detail(incident)).detections.map(({ count }) => count).sort((x, y) => x - y)).toEqual([300, 1_000]);
    // Resolved: the next one opens another.
    await resolve(incident);
    await got(a, reads(300), 10 * MINUTE);
    expect((await incidentsOf(a)).map(({ status }) => status).sort()).toEqual(["open", "resolved"]);
  });

  it("asks the database for nobody below three hundred, and once for all who pass it within ten minutes", async () => {
    const a = await shop();
    const before = transactions;
    await got(a, visitors(20, 200));
    expect(transactions).toBe(before);
    readsOfUsual = 0;
    await got(a, visitors(30, 300, {}, 150));
    expect(await rulesOf(a)).toHaveLength(30);
    await got(a, visitors(1, 300, {}, 190), 9 * MINUTE);
    expect(readsOfUsual).toBe(1);
    await got(a, visitors(1, 300, {}, 191), 2 * MINUTE);
    expect(readsOfUsual).toBe(2);
  });

  it("holds one connection while that is read, however many wait for it, and asks nothing twice", async () => {
    const a = await shop();
    let release = () => {};
    held = new Promise((resolve) => {
      release = resolve;
    });
    readsOfUsual = 0;
    openAtMost = 0;
    clock.ms += 1_000;
    for (const list of [visitors(30, 300, {}, 150), visitors(30, 100, {}, 150)]) {
      for (let from = 0; from < list.length; from += 100) {
        const events = list.slice(from, from + 100).map((read, n) => eventOf(a, read, n));
        expect((await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)))).status).toBe(202);
      }
    }
    expect([openNow, openAtMost]).toEqual([1, 1]);
    release();
    held = undefined;
    await detector.flush();
    expect(readsOfUsual).toBe(1);
    const incidents = await incidentsOf(a);
    expect(incidents.map(({ detection_count }) => detection_count)).toEqual(Array(30).fill(1));
    // With what came in the meantime.
    expect((await detail(incidents[0])).detections[0]?.count).toBe(400);
  });

  it("asks a client of a busy route again when it got as much as it takes, or ten minutes later", async () => {
    const a = await shop(visitors(20, 10));
    await got(a, reads(300));
    const before = transactions;
    for (let n = 0; n < 6; n++) await got(a, reads(100));
    expect(transactions).toBe(before);
    await got(a, reads(100));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // What was usual then says nothing about another week.
    const b = await shop(visitors(20, 20));
    await got(b, reads(300));
    expect(await incidentsOf(b)).toEqual([]);
    clock.ms += 9 * 24 * HOUR;
    await got(b, visitors(20, 3));
    await got(b, reads(300), 61 * MINUTE);
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("survives an error of a question: it says so without data, and asks again a minute later", async () => {
    const a = await shop();
    warnings.length = 0;
    broken = true;
    await got(a, reads(300));
    broken = false;
    expect(await incidentsOf(a)).toEqual([]);
    expect(warnings).toEqual(["detector failed Error"]);
    const before = transactions;
    await got(a, reads(1), 59_000);
    expect(transactions).toBe(before);
    await got(a, reads(1), 1_000);
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("keeps its counters apart: ordinary readers push out no window of another rule", async () => {
    startDetector({ maxKeys: 50, maxKeysPerOrg: 20 });
    const a = await shop();
    const guess = { status: 401, method: "POST", route: "/enter", fresh: null, network: 3 } as const;
    await got(a, reads(29, guess));
    await got(a, visitors(60, 2));
    expect(detector.trackedKeys()).toBeLessThanOrEqual(100);
    await got(a, reads(1, guess));
    expect(await rulesOf(a)).toEqual(["failed-signin-burst"]);
    // A slow client among many that come and go stays counted: the lightest give way, not the one that waits longest.
    await got(a, reads(31));
    const list = Array.from({ length: 270 }, (_, n) => [...reads(1), ...visitors(30, 1, {}, 100 + ((30 * n) % 150))]);
    for (const [n, batch] of list.entries()) {
      for (const [m, read] of batch.entries()) if (m > 0) batch[m] = { ...read, host: 1 + (n % 250) };
      await got(a, batch);
    }
    expect(await rulesOf(a)).toEqual(["failed-signin-burst", "scraping"]);
    startDetector();
  });

  it("leaves a walk over refused objects to its own rule", async () => {
    const a = await shop();
    await got(a, [...reads(100, { status: 403 }), ...reads(90)]);
    expect(await rulesOf(a)).toEqual(["enumeration"]);
  });
});
