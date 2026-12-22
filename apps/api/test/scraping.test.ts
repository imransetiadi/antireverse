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
import { USUAL_EVENTS } from "../src/detect/reading.ts";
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
  const warnings: string[] = [];

  beforeAll(async () => {
    api = await makeTestApi({ now });
    const counting: Db = {
      tx: (scope, fn) => {
        transactions++;
        return api.db.tx(scope, (q) =>
          fn({
            query: (sql, params) => {
              if (sql.includes(`LIMIT ${USUAL_EVENTS}`)) {
                readsOfUsual++;
                if (broken) return Promise.reject(new Error("injected 10.0.0.7"));
              }
              return q.query(sql, params);
            },
          }),
        );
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
    const { network = 0, host = 7, status = 200, fresh = true, route = PRODUCTS, method = "GET" } = read;
    return {
      ...EXAMPLE_SHIELD_EVENT,
      event_id: uuidv7(clock.ms),
      ts: new Date(clock.ms - 500 + n).toISOString(),
      request: { method, route, status, latency_ms: 1, ...(fresh === null ? {} : { new_object: fresh }) },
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

  it("wants ten times what the clients of the route usually get: a page of a hundred pictures is no scraping", async () => {
    const a = await shop(visitors(20, 100));
    await got(a, reads(999));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // Another route of the same App has a measure of its own.
    const b = await shop(visitors(20, 100), visitors(20, 3, { route: "/api/articles/:id" }));
    await got(b, reads(300, { route: "/api/articles/:id" }));
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("takes for usual what nineteen of twenty clients stay under, each in its busiest hour", async () => {
    // Two of forty got a lot: that is not usual. Three are.
    const a = await shop(visitors(38, 3), visitors(2, 200, {}, 200));
    await got(a, reads(300));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    const b = await shop(visitors(37, 3), visitors(3, 200, {}, 200));
    await got(b, reads(1_999));
    expect(await incidentsOf(b)).toEqual([]);
    // Of a few clients the first never counts: one address could raise the measure for the next.
    const d = await shop(visitors(20, 3), reads(299, { network: 9 }));
    await got(d, reads(300));
    expect(await rulesOf(d)).toEqual(["scraping"]);
    // Fifty in each of three hours are fifty.
    const c = await app();
    for (let hour = 0; hour < 3; hour++) await got(c, visitors(20, 50), HOUR);
    await got(c, reads(499), 61 * MINUTE);
    expect(await incidentsOf(c)).toEqual([]);
    await got(c, reads(1));
    expect(await rulesOf(c)).toEqual(["scraping"]);
  });

  it("takes twenty other clients to go by: those before, or else those of the last hour", async () => {
    const a = await app();
    await got(a, visitors(20, 50));
    await got(a, reads(499));
    expect(await incidentsOf(a)).toEqual([]);
    await got(a, reads(1));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // With fewer it wants a thousand objects; others that read as much beside it change nothing.
    const b = await shop(visitors(19, 3));
    await got(b, [...visitors(4, 299, {}, 200), ...reads(999)]);
    expect(await incidentsOf(b)).toEqual([]);
    await got(b, reads(1));
    expect(await rulesOf(b)).toEqual(["scraping"]);
    // Where nobody was at all, too.
    const c = await app();
    await got(c, reads(1_000));
    expect(await rulesOf(c)).toEqual(["scraping"]);
    // And more than that where the few that came before got a lot, such as the first visitors of a map.
    const d = await shop(visitors(3, 150));
    await got(d, reads(1_499));
    expect(await incidentsOf(d)).toEqual([]);
    await got(d, reads(1));
    expect(await rulesOf(d)).toEqual(["scraping"]);
  });

  it("does not compare a client with itself, nor with those already told of, crawlers and allowed networks", async () => {
    // One of the others got a lot as well. That is no measure; two would be one.
    const a = await shop(visitors(20, 3), reads(290), reads(290, { network: 9 }));
    await got(a, reads(300));
    expect(await rulesOf(a)).toEqual(["scraping"]);
    // The first is told of; two hours later another one comes.
    await got(a, reads(300, { network: 1 }), 2 * HOUR);
    expect(await rulesOf(a)).toEqual(["scraping", "scraping"]);

    const crawler = { actor: { ip_prefix: "66.249.66.0/24", ip_hash: null } };
    const allowed = { network: 8 };
    const b = await shop(visitors(20, 3), reads(290, crawler), reads(290, allowed), reads(290, { network: 9 }));
    await allow("10.0.8.7/32", b.appId);
    await got(b, reads(300));
    expect(await rulesOf(b)).toEqual(["scraping"]);
  });

  it("compares only with older Events of the same App and Environment", async () => {
    const other = await shop(visitors(20, 200));
    const a = await shop();
    await got(other, visitors(20, 200));
    // Those that read beside it do not raise the measure.
    await got(a, visitors(20, 299, {}, 200));
    await got(a, reads(300));
    expect(await rulesOf(a)).toEqual(["scraping"]);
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
    expect(readsOfUsual).toBe(1);
  });

  it("asks a client of a busy route again only when it got as much as it takes", async () => {
    const a = await shop(visitors(20, 100));
    await got(a, reads(300));
    const before = transactions;
    for (let n = 0; n < 6; n++) await got(a, reads(100));
    expect(transactions).toBe(before);
    await got(a, reads(100));
    expect(await rulesOf(a)).toEqual(["scraping"]);
  });

  it("survives an error of a question: it says so without data, and asks again a minute later", async () => {
    const a = await shop();
    warnings.length = 0;
    broken = true;
    await got(a, reads(300));
    broken = false;
    expect(await incidentsOf(a)).toEqual([]);
    expect(warnings).toEqual(["detector failed Error"]);
    await got(a, reads(1), MINUTE);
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
    // Among them a client that goes on stays counted.
    for (let round = 0; round < 10; round++) await got(a, [...reads(30), ...visitors(15, 1, {}, 100 + 15 * round)]);
    expect(await rulesOf(a)).toEqual(["failed-signin-burst", "scraping"]);
    startDetector();
  });

  it("leaves a walk over refused objects to its own rule", async () => {
    const a = await shop();
    await got(a, [...reads(100, { status: 403 }), ...reads(90)]);
    expect(await rulesOf(a)).toEqual(["enumeration"]);
  });
});
