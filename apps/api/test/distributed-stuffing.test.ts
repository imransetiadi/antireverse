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
import { signInRoute } from "../src/detect/rules.ts";
import { insertKey } from "../src/stores/keys.ts";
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

// Slice 33b, D-284: sign-ins refused for a hundred networks within five minutes, at least half of the networks that
// signed in kept out, and at least three times as many as is usual there. Events go through ingest, as Shield sends them.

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
      // Shield on a mounted router does not know the path above it.
      "(mount)/login",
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
  let organizationId: string;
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
    const organization = await createOrganization(api, "Organization");
    organizationId = organization.organization.id;
    admin = organization.admin_key.key;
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

  /**
   * An attack of `networks` within the minute from now. The Detector looks at the first hundred, and at all of them a
   * minute later: it is that look that judges the whole.
   */
  async function attack(a: App, networks: number): Promise<void> {
    await answers(a, refused(100), 0);
    await answers(a, refused(networks - 100, {}, 100), MINUTE / 2);
    await answers(a, refused(100), MINUTE / 2);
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

  it("stays quiet when most networks get in: a flash sale", async () => {
    const a = await app();
    await answers(a, [...accepted(121), ...refused(120)]);
    expect(await incidentsOf(a)).toEqual([]);
    const b = await app();
    await answers(b, [...accepted(100), ...refused(100)]);
    expect(await waves(b)).toHaveLength(1);
  });

  it("judges a network by its own sign-ins: refused once and then let in is no attack", async () => {
    // Everybody mistypes once, or an app answers 401 to ask for a second factor.
    const each = (statuses: readonly number[]) =>
      refused(150).flatMap(({ network }) => statuses.map((status) => ({ network, status })));
    const a = await app();
    await answers(a, each([401, 200]));
    expect(await waves(a)).toEqual([]);
    // Networks many customers share: one of four attempts fails in each.
    const b = await app();
    await answers(b, each([401, 302, 302, 302]));
    expect(await waves(b)).toEqual([]);
    const c = await app();
    await answers(c, each([401, 401, 200]));
    expect(await waves(c)).toHaveLength(1);
  });

  it("is not hidden by one address, however much it sends and whatever is answered", async () => {
    for (const status of [200, 400, 404, 500]) {
      const a = await app();
      await answers(a, [...refused(100), ...Array.from({ length: 400 }, () => ({ network: 9_000, status }))]);
      expect(await waves(a), String(status)).toHaveLength(1);
    }
  });

  it("stays quiet when as many networks are refused at other hours: a large App", async () => {
    const hours = [1, 2, 3, 6, 12, 24];
    const a = await app();
    await earlier(a, hours, () => refused(40));
    await attack(a, 119);
    expect(await waves(a)).toEqual([]);
    const b = await app();
    await earlier(b, hours, () => refused(40));
    await attack(b, 120);
    expect(await waves(b)).toHaveLength(1);
  });

  it("knows the rhythm of a day and of a week: the same time yesterday or a week ago counts by itself", async () => {
    for (const hour of [24, 168]) {
      const a = await app();
      // A quiet night before a working morning.
      await earlier(a, [1, 2, 3, 6, 12, hour], (at) => refused(at === hour ? 40 : 2));
      await attack(a, 119);
      expect(await waves(a), String(hour)).toEqual([]);
      const b = await app();
      await earlier(b, [1, 2, 3, 6, 12, hour], (at) => refused(at === hour ? 40 : 2));
      await attack(b, 120);
      expect(await waves(b), String(hour)).toHaveLength(1);
    }
  });

  it("takes the median of the hours in which the route was used", async () => {
    // Two hours: the middle is between them.
    for (const [networks, incidents] of [
      [119, 0],
      [120, 1],
    ] as const) {
      const c = await app();
      await earlier(c, [2, 12], (hour) => refused(hour === 2 ? 30 : 50));
      await attack(c, networks);
      expect(await waves(c)).toHaveLength(incidents);
    }
    // An hour in which only others used the App says nothing.
    const d = await app();
    await earlier(d, [1, 2, 3, 6, 12], (hour) => (hour === 12 ? refused(50) : refused(50, { route: "/api/orders" })));
    await attack(d, 120);
    expect(await waves(d)).toEqual([]);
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

  it("looks no further back than it took to see the networks", async () => {
    // Four minutes ago everybody got in. The attack is of this minute.
    const a = await app();
    await answers(a, accepted(300));
    await answers(a, refused(100), 4 * MINUTE);
    expect(await waves(a)).toHaveLength(1);
    // And as far as that: the first of the hundred came four minutes ago.
    const b = await app();
    await answers(b, refused(50));
    await answers(b, refused(50, {}, 50), 4 * MINUTE);
    expect((await detail(b)).detections[0]).toMatchObject({ count: 100, networks: 100 });
  });

  it("counts a network from its last refusal on", async () => {
    const a = await app();
    await answers(a, refused(60));
    await answers(a, refused(60), 4 * MINUTE);
    // The first refusals are over by now, the second ones are not.
    await answers(a, refused(50, {}, 60), 2 * MINUTE);
    expect(await waves(a)).toHaveLength(1);
  });

  it("asks once a minute, and starts from nothing after each time", async () => {
    const a = await app();
    await earlier(a, [1, 2], () => refused(90));
    const before = reads;
    await answers(a, refused(100), 0);
    expect(reads - before).toBe(1);
    await answers(a, refused(100), MINUTE - 1);
    expect(reads - before).toBe(1);
    await answers(a, refused(99), 1);
    expect(reads - before).toBe(1);
    await answers(a, refused(1, {}, 99), 0);
    expect(reads - before).toBe(2);
    expect(await waves(a)).toEqual([]);
  });

  it("asks once a minute in a large attack too, which fills the Detector's memory with networks", async () => {
    const a = await app();
    const before = reads;
    for (let n = 0; n < 12; n++) await answers(a, refused(500, {}, n * 500), 5_000);
    expect(await waves(a)).toHaveLength(1);
    expect(reads - before).toBeLessThanOrEqual(2);
  }, 60_000);

  it("leaves out the minutes of an attack only: ordinary hours between two of them stay usual", async () => {
    const a = await app();
    const hourly = async (hours: number) => {
      for (let n = 0; n < hours; n++) await answers(a, refused(90), HOUR);
    };
    await hourly(4);
    clock.ms += HOUR;
    await attack(a, 400);
    // The attack took a minute.
    clock.ms -= MINUTE;
    await hourly(12);
    clock.ms += HOUR;
    await attack(a, 400);
    const [incident] = await waves(a);
    expect(incident?.detection_count).toBe(2);
    // Every earlier hour is between the first attack and the second; 110 is no more than usual.
    await answers(a, refused(110), HOUR - MINUTE);
    expect((await waves(a)).map(({ detection_count }) => detection_count)).toEqual([2]);
  }, 60_000);

  it("leaves out the minutes before a Detection too, in which its attack began", async () => {
    const a = await app();
    await answers(a, refused(60), 0);
    await answers(a, refused(60, {}, 60), 4 * MINUTE);
    expect(await waves(a)).toHaveLength(1);
    // An hour after its first refusals: the 60 of then are the attack, not what is usual.
    await answers(a, refused(110), HOUR - 4 * MINUTE);
    expect((await waves(a)).map(({ detection_count }) => detection_count)).toEqual([2]);
  });

  it("believes the stored Events, not the order in which they arrive", async () => {
    const a = await app();
    const stored: StoredEvent[] = [];
    const unsubscribe = api.bus.subscribeAll((event) => void stored.push(event));
    stop();
    await answers(a, refused(50));
    await answers(a, refused(50, {}, 50), 2_000);
    unsubscribe();
    stop = detector.start();
    const hold = await app();
    // What is not stored is no attack, whatever the bus says: here half of it.
    await answers(hold, refused(50));
    for (const event of stored.slice(50)) {
      api.bus.publish({ ...event, app_id: hold.appId, received_at: now().toISOString() });
    }
    await detector.flush();
    expect(await waves(hold)).toEqual([]);
    // The batch received later is heard first: the span still reaches to its Events.
    for (const event of [...stored.slice(50), ...stored.slice(0, 50)]) api.bus.publish(event);
    await detector.flush();
    expect((await detail(a)).detections[0]).toMatchObject({ count: 100, networks: 100 });
  });

  it("keeps one Incident current while the attack goes on", async () => {
    const a = await app();
    for (let n = 0; n < 12; n++) await answers(a, refused(150, {}, n * 150), 10_000);
    const [incident] = await waves(a);
    expect(await waves(a)).toHaveLength(1);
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

  it("keeps Environments apart: neither one's sign-ins nor its Incident say what is usual in the other", async () => {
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
    api.issuedKeys.push(generated.key);
    const staging: App = { ...a, key: generated.key };
    // An hour ago: ordinary in one, an attack in the other.
    await answers(staging, refused(300));
    expect((await waves(a)).map(({ environment }) => environment)).toEqual(["staging"]);
    await answers(a, refused(90));
    // 110 are no more than usual here, although staging had its Incident at that very time.
    clock.ms += HOUR;
    await answers(staging, accepted(500), 0);
    await answers(a, refused(110), 0);
    expect((await waves(a)).map(({ environment }) => environment)).toEqual(["staging"]);
    // And the other way round: staging's 500 good sign-ins do not hide an attack here.
    await answers(staging, accepted(500), HOUR);
    await attack(a, 400);
    expect((await waves(a)).map(({ environment }) => environment).sort()).toEqual(["development", "staging"]);
  });

  it("does not take another route's attack, or another rule's Incident, for this one's", async () => {
    const a = await app();
    await answers(a, refused(90));
    await answers(a, refused(300, { route: "/admin/login" }));
    // One network that fails often: "Failed sign-in burst", at the same time.
    await answers(
      a,
      Array.from({ length: 40 }, () => ({ network: 1 })),
    );
    expect((await incidentsOf(a)).map(({ rule }) => rule).sort()).toEqual([
      "distributed-stuffing",
      "failed-signin-burst",
    ]);
    // An hour later: still 90 usual on this route.
    await answers(a, refused(110), HOUR);
    expect((await waves(a)).map(({ route }) => route)).toEqual(["POST /admin/login"]);
  });

  it("counts a route a login protection covers, and nothing Shield blocked itself", async () => {
    const a = await app();
    await answers(a, refused(100, { route: "/enter", decision: { limit_rule_id: RULE_ID } }));
    expect((await waves(a)).map(({ route }) => route)).toEqual(["POST /enter"]);
    const b = await app();
    const blocked = { action: "block", mode: "enforce", rule_id: RULE_ID } as const;
    await answers(b, refused(150, { status: 403, decision: blocked }));
    expect(await waves(b)).toEqual([]);
    // Beside an attack: neither counted nor shown.
    const throttled = { ...blocked, action: "throttle" } as const;
    for (const own of [
      { status: 403, decision: blocked },
      { status: 429, decision: throttled },
    ]) {
      const c = await app();
      await answers(c, [...refused(200, own, 200), ...refused(100)]);
      const { detections, evidence } = await detail(c);
      expect(detections[0]).toMatchObject({ count: 100, networks: 100 });
      expect(evidence.every((event) => event.decision.action === "allow")).toBe(true);
    }
    await answers(b, refused(150, { route: "/api/session/refresh" }));
    expect(await waves(b)).toEqual([]);
  });

  it("opens one Incident, not two, when a login protection answers for a pattern of routes", async () => {
    const a = await app();
    const stamped = { limit_rule_id: RULE_ID };
    // Shield records its own 429 under the Rule's path, not under the route.
    const throttled = { ...stamped, action: "throttle", mode: "enforce", rule_id: RULE_ID } as const;
    await answers(a, refused(150, { route: "/api/auth/login", decision: stamped }));
    await answers(a, refused(150, { route: "/api/auth/*", status: 429, decision: throttled }));
    expect((await waves(a)).map(({ route }) => route)).toEqual(["POST /api/auth/login"]);
    // In monitor mode the app answers: its answer counts.
    const b = await app();
    await answers(b, refused(150, { decision: { ...throttled, mode: "monitor" } }));
    expect(await waves(b)).toHaveLength(1);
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
