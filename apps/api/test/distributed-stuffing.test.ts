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
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { signInRoute } from "../src/detect/rules.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  expectProblem,
  json,
  makeTestApi,
  type TestApi,
  uuidv7,
} from "./helpers.ts";

// Slice 33b, D-284: sign-ins refused for a hundred networks within five minutes, at least half of all sign-ins of the
// route, and at least three times the networks that are usual there. Events go through ingest, as Shield sends them.

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const RULE_ID = "rul_aaaaaaaaaaaaaaaaaaaaaaaa";

interface App {
  appId: string;
  key: string;
}
interface Answer {
  network: number;
  status?: number;
  method?: ShieldEvent["request"]["method"];
  route?: string;
  decision?: Partial<ShieldEvent["decision"]>;
}

const networkOf = (network: number) => `10.${Math.floor(network / 256)}.${network % 256}`;
/** `count` refused sign-ins, each from a network of its own. */
const refused = (count: number, over: Partial<Answer> = {}, from = 0): Answer[] =>
  Array.from({ length: count }, (_, n) => ({ network: from + n, ...over }));
const accepted = (count: number, over: Partial<Answer> = {}) => refused(count, { status: 200, ...over }, 5_000);

describe("which requests are sign-ins", () => {
  const route = (over: Partial<Answer>) => {
    const { method = "POST", route: path = "/login", decision = {} } = over;
    return signInRoute({
      ...EXAMPLE_SHIELD_EVENT,
      request: { ...EXAMPLE_SHIELD_EVENT.request, method, route: path },
      decision: { ...EXAMPLE_SHIELD_EVENT.decision, ...decision },
      organization_id: "org_0123456789abcdef01234567",
      app_id: "app_89abcdef0123456789abcdef",
      environment: "development",
      received_at: "2026-11-12T12:00:00.000Z",
    });
  };

  it("takes a POST whose last segment is a common name for it", () => {
    for (const path of [
      "/login",
      "/api/login",
      "/api/v1/sign-in",
      "/users/sign_in",
      "/Account/LogIn",
      "/log_in/",
      "/logon",
      "/authenticate",
      "/session",
      "/api/sessions",
    ]) {
      expect(route({ route: path }), path).toBe(`POST ${path}`);
    }
  });

  it("leaves out what only looks like it", () => {
    for (const path of [
      "/session/refresh",
      "/token",
      "/me",
      "/login/help",
      "/catalogin",
      "/logins",
      "/",
      "unmatched",
    ]) {
      expect(route({ route: path }), path).toBeNull();
    }
    expect(route({ method: "GET" })).toBeNull();
    expect(route({ method: "GET", route: "/api/session" })).toBeNull();
  });

  it("takes any route a login protection matched", () => {
    const decision = { limit_rule_id: RULE_ID };
    expect(route({ route: "/enter", decision })).toBe("POST /enter");
    expect(route({ route: "/basic", method: "GET", decision })).toBe("GET /basic");
    expect(route({ route: "/enter", decision: { limit_rule_id: null } })).toBeNull();
  });
});

describe("Distributed credential stuffing", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: () => void;
  let admin: string;
  let reads = 0;
  const alerts: string[] = [];

  beforeAll(async () => {
    api = await makeTestApi({ now });
    const counting: Db = {
      tx: (scope, fn) => {
        reads++;
        return api.db.tx(scope, fn);
      },
      close: () => Promise.resolve(),
    };
    const notifier = { incidentOpened: (incident: Incident) => void alerts.push(incident.id) };
    detector = createDetector({ db: counting, bus: api.bus, notifier, now });
    stop = detector.start();
    admin = (await createOrganization(api, "Organization")).admin_key.key;
  });
  afterAll(async () => {
    stop();
    await api.close();
  });

  async function app(): Promise<App> {
    // Scenarios are days apart: nothing of one is an earlier hour of the next.
    clock.ms += 72 * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }

  /** The answers arrive together, as Shield sends them, `after` ms after the last ones. */
  async function answers(a: App, list: readonly Answer[], after = 1_000): Promise<void> {
    clock.ms += after;
    for (let from = 0; from < list.length; from += 100) {
      const events = list.slice(from, from + 100).map(
        ({ network, status = 401, method = "POST", route = "/login", decision = {} }, n) =>
          ({
            ...EXAMPLE_SHIELD_EVENT,
            event_id: uuidv7(clock.ms),
            ts: new Date(clock.ms - 500 + n).toISOString(),
            request: { method, route, status, latency_ms: 1 },
            decision: { ...EXAMPLE_SHIELD_EVENT.decision, limit_rule_id: null, ...decision },
            actor: { ip_prefix: `${networkOf(network)}.0/24`, ip_hash: actorHash(a.key, `${networkOf(network)}.7`) },
          }) satisfies ShieldEvent,
      );
      const res = await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)));
      expect(res.status).toBe(202);
    }
    await detector.flush();
  }
  /** What happened at some hours before now, without moving the clock for good. */
  async function earlier(a: App, hours: readonly number[], list: (hour: number) => readonly Answer[]): Promise<void> {
    const at = clock.ms;
    for (const hour of [...hours].sort((x, y) => y - x)) {
      clock.ms = at - hour * HOUR;
      await answers(a, list(hour), 0);
    }
    clock.ms = at;
  }

  async function incidentsOf(a: App): Promise<Incident[]> {
    const res = await api.app.request(`/v1/incidents?app_id=${a.appId}`, { headers: bearer(admin) });
    return ListIncidentsResponseSchema.parse(await res.json()).incidents;
  }
  const waves = async (a: App) => (await incidentsOf(a)).filter(({ rule }) => rule === "distributed-stuffing");
  async function detail(a: App) {
    const [incident] = await waves(a);
    const res = await api.app.request(`/v1/incidents/${incident?.id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  }
  async function setStatus(id: string | undefined, status: "acknowledged" | "resolved") {
    const init = json({ status }, { ...bearer(admin), "x-airverse-reason": "Test" });
    expect((await api.app.request(`/v1/incidents/${id}`, { ...init, method: "PATCH" })).status).toBe(200);
  }

  it("opens one Incident for one refused sign-in from each of a hundred networks", async () => {
    const a = await app();
    await answers(a, refused(99));
    expect(await incidentsOf(a)).toEqual([]);
    await answers(a, refused(1, {}, 99), MINUTE);
    const [incident, ...others] = await incidentsOf(a);
    expect(others).toEqual([]);
    expect(incident).toMatchObject({
      rule: "distributed-stuffing",
      title: "Distributed credential stuffing",
      severity: "high",
      status: "open",
      ip_prefix: null,
      route: "POST /login",
      detection_count: 1,
    });
    expect(alerts.at(-1)).toBe(incident?.id);
    const { detections } = await detail(a);
    expect(detections).toHaveLength(1);
    expect(detections[0]).toMatchObject({ count: 100, networks: 100, ip_prefix: null, route: "POST /login" });
    const span = [detections[0]?.window_start, detections[0]?.window_end].map((ts) => Date.parse(ts ?? ""));
    expect((span[1] ?? 0) - (span[0] ?? 0)).toBeGreaterThanOrEqual(MINUTE);
  });

  it("counts networks, not attempts, and only those of the last five minutes", async () => {
    const a = await app();
    for (let n = 0; n < 4; n++) await answers(a, refused(99, { status: 403 }));
    expect(await waves(a)).toEqual([]);
    // Six minutes later the first 99 are over.
    await answers(a, refused(99, {}, 200), 6 * MINUTE);
    expect(await waves(a)).toEqual([]);
    await answers(a, refused(1, { status: 429 }, 300));
    expect(await waves(a)).toHaveLength(1);
  });

  it("stays quiet when most sign-ins succeed: a flash sale", async () => {
    const a = await app();
    await answers(a, [...accepted(121), ...refused(120)]);
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    await answers(b, [...accepted(100), ...refused(100)]);
    expect(await waves(b)).toHaveLength(1);
  });

  it("stays quiet when as many networks are refused at other hours: a large App", async () => {
    const hours = [1, 2, 3, 6, 12, 24];
    const a = await app();
    await earlier(a, hours, () => refused(40));
    await answers(a, refused(100));
    expect(await waves(a)).toEqual([]);
    const b = await app();
    await earlier(b, hours, () => refused(33));
    await answers(b, refused(100));
    expect(await waves(b)).toHaveLength(1);
  });

  it("takes the median of the hours in which the route was used", async () => {
    // One bad hour does not hide an attack.
    const a = await app();
    await earlier(a, [1, 2, 3, 6, 12, 24], (hour) => (hour === 3 ? refused(90) : refused(5)));
    await answers(a, refused(100));
    expect(await waves(a)).toHaveLength(1);
    // An App of two hours: what it knows is enough.
    const b = await app();
    await earlier(b, [1, 2], () => refused(50));
    await answers(b, refused(100));
    expect(await waves(b)).toEqual([]);
  });

  it("looks back at least a minute: a batch of Events arrives in one instant", async () => {
    const a = await app();
    // Every hour: 60 networks refused, spread over the minute; in one instant it would look like none.
    await earlier(a, [1, 2, 3, 6, 12, 24], () => refused(60));
    clock.ms += 30_000;
    await answers(a, refused(100), 0);
    expect(await waves(a)).toEqual([]);
  });

  it("keeps one Incident current while the attack goes on, and asks the database once a minute", async () => {
    const a = await app();
    const before = reads;
    for (let n = 0; n < 12; n++) await answers(a, refused(150, {}, n * 150), 10_000);
    const [incident] = await waves(a);
    expect(await waves(a)).toHaveLength(1);
    expect(reads - before).toBeLessThanOrEqual(3);
    // A day later it is still the same attack, although it fills every earlier hour.
    for (let hour = 0; hour < 26; hour++) await answers(a, refused(150, {}, hour * 150), HOUR);
    const [later] = await waves(a);
    expect(later?.id).toBe(incident?.id);
    expect(Date.parse(later?.last_seen ?? "")).toBeGreaterThan(clock.ms - MINUTE);
    // Resolved while it goes on: a new Incident says so.
    await setStatus(incident?.id, "resolved");
    await answers(a, refused(150, {}, 9_000), HOUR);
    const now = await waves(a);
    expect(now.map(({ status }) => status).sort()).toEqual(["open", "resolved"]);
  });

  it("tells routes, Environments and Apps apart", async () => {
    const [a, b] = [await app(), await app()];
    await answers(a, [...refused(60), ...refused(60, { route: "/admin/login" }, 100)]);
    await answers(b, refused(60, {}, 300));
    expect([...(await waves(a)), ...(await waves(b))]).toEqual([]);
    await answers(a, [...refused(60, {}, 400), ...refused(60, { route: "/admin/login" }, 500)]);
    expect((await waves(a)).map(({ route }) => route).sort()).toEqual(["POST /admin/login", "POST /login"]);
    expect(await waves(b)).toEqual([]);
  });

  it("counts a route a login protection covers, and nothing Shield blocked itself", async () => {
    const a = await app();
    await answers(a, refused(100, { route: "/enter", decision: { limit_rule_id: RULE_ID } }));
    expect((await waves(a)).map(({ route }) => route)).toEqual(["POST /enter"]);
    const b = await app();
    const blocked = { action: "block", mode: "enforce", rule_id: RULE_ID } as const;
    await answers(b, refused(150, { status: 403, decision: blocked }));
    expect(await waves(b)).toEqual([]);
    await answers(b, refused(150, { route: "/api/session/refresh" }));
    expect(await waves(b)).toEqual([]);
  });

  it("shows the refused sign-ins of its route as evidence, and has no network to block", async () => {
    const a = await app();
    await answers(a, [
      ...refused(5, { route: "/api/orders" }, 700),
      ...accepted(20),
      ...refused(98),
      ...refused(4, { status: 429 }, 98),
    ]);
    const { incident, evidence, actors } = await detail(a);
    expect(evidence).toHaveLength(20);
    for (const event of evidence) {
      expect(event.request).toMatchObject({ method: "POST", route: "/login" });
      expect([401, 429]).toContain(event.request.status);
    }
    expect(actors.length).toBeGreaterThan(0);
    const block = json(
      { target: { kind: "actor", ip_hash: actors[0]?.ip_hash }, ttl_s: 3_600 },
      { ...bearer(admin), "x-airverse-reason": "Test" },
    );
    const problem = await expectProblem(await api.app.request(`/v1/incidents/${incident.id}/containments`, block), 409);
    expect(problem.reason).toBe("containment-not-applicable");
  });
});
