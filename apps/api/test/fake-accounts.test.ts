import {
  EXAMPLE_SHIELD_EVENT,
  FAKE_ACCOUNT_NETWORKS,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  type ShieldEvent,
} from "@antireverse/protocol";
import { actorHash, generateKey, newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Db } from "../src/db/db.ts";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { matchingRules, SIGN_UP_SQL } from "../src/detect/rules.ts";
import { JUDGED_AFTER_MS } from "../src/detect/sign-ups.ts";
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

// Slice 40, D-294: accounts made in bulk. By one network: fifty within an hour, and on a large route ten times what others
// make. By many: a hundred networks that made an account and asked for nothing else. Events go through ingest, as Shield
// sends them.

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const SIGN_UP = "/api/accounts";
const RULE_ID = "rul_aaaaaaaaaaaaaaaaaaaaaaaa";

interface App {
  appId: string;
  key: string;
}
interface Answer {
  /** Null: Shield did not know the address. */
  network: number | null;
  status?: number;
  method?: ShieldEvent["request"]["method"];
  route?: string;
  decision?: Partial<ShieldEvent["decision"]>;
  /** By the clock of its Shield, against the time of arrival. */
  ts?: number;
}

const networkOf = (network: number) => `10.${Math.floor(network / 256)}.${network % 256}`;
const times = (count: number, answer: (n: number) => Answer): Answer[] =>
  Array.from({ length: count }, (_, n) => answer(n));
/** `count` accounts that one network makes. */
const from = (network: number, count: number, over: Partial<Answer> = {}) => times(count, () => ({ network, ...over }));
/** An account for each of `count` networks. */
const homes = (count: number, first = 1_000, over: Partial<Answer> = {}) =>
  times(count, (n) => ({ network: first + n, ...over }));
const page = (answer: Answer): Answer => ({ network: answer.network, method: "GET", route: "/", status: 200 });

/** Everybody who makes an account opens a page before each. */
const people = (list: readonly Answer[]) => list.flatMap((answer) => [page(answer), answer]);
/** Five networks that make `count` accounts each. */
const five = (count: number) => [100, 101, 102, 103, 104].flatMap((network) => from(network, count));

const stored = ({ network, status = 201, method = "POST", route = SIGN_UP, decision = {} }: Answer): ShieldEvent => ({
  ...EXAMPLE_SHIELD_EVENT,
  request: { method, route, status, latency_ms: 1 },
  decision: { ...EXAMPLE_SHIELD_EVENT.decision, limit_rule_id: null, ...decision },
  actor: { ip_prefix: network === null ? null : `${networkOf(network)}.0/24`, ip_hash: null },
});

const MAKES_ONE: readonly string[] = [
  "/register",
  "/api/v1/register",
  "/auth/registration",
  "/registrations",
  "/signup",
  "/users/sign-up",
  "/users/sign_up/",
  "/Account/SignUp",
  "/api/accounts",
  "/account",
  "/users",
  "/user",
  "/api/users/create",
  "/accounts/new",
  "/createAccount",
  "/create-user",
  "/new_account",
  // Shield on a mounted router does not know the path above it.
  "(mount)/register",
  "register",
];
const MAKES_NONE: readonly string[] = [
  "/",
  "/login",
  "/users/:id",
  "/users/search",
  "/accounts/:id/close",
  "/orders/create",
  "/registered",
  "/unregister",
  "/account-settings",
  "/superusers",
  "/api/registry",
  "unmatched",
];

describe("which requests make an account", () => {
  const counts = (answer: Partial<Answer>) =>
    matchingRules({
      ...stored({ network: 1, ...answer }),
      organization_id: "org_0123456789abcdef01234567",
      app_id: "app_89abcdef0123456789abcdef",
      environment: "development",
      received_at: "2026-11-12T12:00:00.000Z",
    }).some(({ key }) => key === "fake-accounts");

  it("takes a POST that the app accepted on a route with a common name for it", () => {
    for (const route of MAKES_ONE) expect(counts({ route }), route).toBe(true);
    for (const status of [200, 201, 204, 302, 303]) expect(counts({ status }), String(status)).toBe(true);
  });

  it("leaves out what only looks like it", () => {
    for (const route of MAKES_NONE) expect(counts({ route }), route).toBe(false);
    for (const status of [400, 401, 403, 409, 422, 429, 500]) expect(counts({ status }), String(status)).toBe(false);
    for (const method of ["GET", "PUT", "DELETE", "OPTIONS"] as const) expect(counts({ method }), method).toBe(false);
  });
});

describe("Fake accounts", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: () => void;
  let organizationId: string;
  let admin: string;
  let reads = 0;
  const alerts: string[] = [];
  const notifier = { incidentOpened: (incident: Incident) => void alerts.push(incident.id) };
  const counting = (): Db => ({
    tx: (scope, fn) => {
      reads++;
      return api.db.tx(scope, fn);
    },
    close: () => Promise.resolve(),
  });

  beforeAll(async () => {
    api = await makeTestApi({ now });
    detector = createDetector({ db: counting(), bus: api.bus, notifier, now });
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
    // Scenarios are more than a week apart: nothing of one is an earlier hour of the next.
    clock.ms += 10 * 24 * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }

  /** The answers arrive together, as Shield sends them, `after` ms after the last ones. */
  async function answers(a: App, list: readonly Answer[], after = SECOND): Promise<void> {
    clock.ms += after;
    for (let start = 0; start < list.length; start += 100) {
      const events = list.slice(start, start + 100).map((answer, n) => {
        const { network } = answer;
        const hash = network === null ? null : actorHash(a.key, `${networkOf(network)}.7`);
        const event = stored(answer);
        return {
          ...event,
          event_id: uuidv7(clock.ms),
          ts: new Date(clock.ms - 500 + n + (answer.ts ?? 0)).toISOString(),
          actor: { ...event.actor, ip_hash: hash },
        } satisfies ShieldEvent;
      });
      const res = await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)));
      expect(res.status).toBe(202);
    }
    await detector.flush();
  }
  /** Until nothing more is to be asked about: with a clock of ours the Detector asks what is due when it is flushed. */
  async function wait(ms = JUDGED_AFTER_MS): Promise<void> {
    clock.ms += ms;
    await detector.flush();
  }
  const block = async (cidr: string, a?: App) => {
    const entry = json({ cidr, note: "Known", ...(a === undefined ? {} : { app_id: a.appId }) }, bearer(admin));
    expect((await api.app.request("/v1/allowlist", entry)).status).toBe(201);
  };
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
    const { incidents } = ListIncidentsResponseSchema.parse(await res.json());
    return incidents.filter(({ rule }) => rule === "fake-accounts");
  }
  const networksOf = async (a: App) => (await incidentsOf(a)).map(({ ip_prefix }) => ip_prefix).sort();
  async function detail(id: string | undefined) {
    const res = await api.app.request(`/v1/incidents/${id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  }

  it("asks PostgreSQL the same question as the Detector, and the index holds the same Events", async () => {
    const { rows } = await api.db.owner((q) =>
      q.query<{ predicate: string }>(
        "SELECT pg_get_expr(indpred, indrelid) AS predicate FROM pg_index WHERE indexrelid = 'events_sign_ups'::regclass",
      ),
    );
    const list = [
      ...[...MAKES_ONE, ...MAKES_NONE].map((route): Answer => ({ network: 1, route })),
      ...[200, 302, 400, 409, 500].map((status): Answer => ({ network: 1, status })),
      { network: 1, method: "GET" } as Answer,
    ];
    for (const condition of [SIGN_UP_SQL, rows[0]?.predicate ?? "false"]) {
      const { rows: said } = await api.db.owner((q) =>
        q.query<{ holds: boolean }>(
          `SELECT ${condition} AS holds FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS e(payload, n) ORDER BY n`,
          [JSON.stringify(list.map(stored))],
        ),
      );
      const expected = list.map(
        ({ route = SIGN_UP, status = 201, method = "POST" }) =>
          (route === SIGN_UP || MAKES_ONE.includes(route)) && status < 400 && method === "POST",
      );
      expect(said.map(({ holds }) => holds)).toEqual(expected);
    }
  });

  describe("of one network", () => {
    it("opens an Incident about the network at its fiftieth account within an hour", async () => {
      const a = await app();
      await answers(a, from(1, 49));
      expect(await incidentsOf(a)).toEqual([]);
      await answers(a, from(1, 1), 59 * MINUTE);
      const [incident, ...others] = await incidentsOf(a);
      expect(others).toEqual([]);
      expect(incident).toMatchObject({
        title: "Fake accounts",
        severity: "medium",
        status: "open",
        ip_prefix: "10.0.1.0/24",
        route: null,
        detection_count: 1,
      });
      expect(alerts.at(-1)).toBe(incident?.id);
      const { detections } = await detail(incident?.id);
      expect(detections).toEqual([
        expect.objectContaining({ count: 50, networks: null, ip_prefix: "10.0.1.0/24", route: `POST ${SIGN_UP}` }),
      ]);
      const span = [detections[0]?.window_start, detections[0]?.window_end].map((ts) => Date.parse(ts ?? ""));
      expect((span[1] ?? 0) - (span[0] ?? 0)).toBeGreaterThan(58 * MINUTE);
    });

    it("stays quiet about a class, a slow network, and one whose sign-ups the app refuses", async () => {
      const a = await app();
      await answers(a, from(1, 30));
      // The class next door, and an hour later another.
      await answers(a, from(2, 30));
      await answers(a, from(1, 30), 61 * MINUTE);
      await answers(a, from(3, 100, { status: 409 }));
      await answers(a, from(4, 100, { route: "/login", status: 200 }));
      await answers(a, from(5, 100, { status: 403, decision: { action: "block", mode: "enforce", rule_id: RULE_ID } }));
      await answers(
        a,
        times(100, () => ({ network: null })),
      );
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
    });

    it("counts an hour by the time the accounts were made, not by when their Shield could send them", async () => {
      const a = await app();
      // Fifteen an hour, sent at once after five hours.
      await answers(
        a,
        [4, 3, 2, 1, 0].flatMap((hours) => from(1, 15, { ts: -hours * HOUR })),
      );
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      // Its busiest hour counts, whatever it did later, and whatever another server's clock says.
      await answers(a, [...from(2, 50, { ts: -5 * HOUR }), ...from(2, 1)]);
      await wait();
      await answers(a, [...from(3, 50), ...from(3, 1, { ts: 61 * MINUTE })]);
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.2.0/24", "10.0.3.0/24"]);
      const [incident] = (await incidentsOf(a)).filter(({ ip_prefix }) => ip_prefix === "10.0.2.0/24");
      const [detection] = (await detail(incident?.id)).detections;
      expect(detection?.count).toBe(50);
      const span = [detection?.window_start, detection?.window_end].map((ts) => Date.parse(ts ?? ""));
      expect((span[1] ?? 0) - (span[0] ?? 0)).toBeLessThan(MINUTE);
    });

    it("tells of the accounts made since, and of none twice", async () => {
      const a = await app();
      await answers(a, from(1, 60));
      await answers(a, from(1, 49), 2 * MINUTE);
      expect((await incidentsOf(a)).map(({ detection_count }) => detection_count)).toEqual([1]);
      await answers(a, from(1, 1), 2 * MINUTE);
      const [incident] = await incidentsOf(a);
      expect(incident?.detection_count).toBe(2);
      expect((await detail(incident?.id)).detections.map(({ count }) => count).sort()).toEqual([50, 60]);
    });

    it("tells of every network that reached it, whichever makes the last account", async () => {
      const a = await app();
      await answers(a, [...from(1, 70), ...from(2, 60), ...from(3, 49)]);
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.1.0/24", "10.0.2.0/24"]);
    });

    it("tells of ten at once and of the others with the next questions, though nobody comes any more", async () => {
      const a = await app();
      const before = alerts.length;
      await answers(
        a,
        [100, 101, 102].flatMap((network) => from(network, 33)),
      );
      // The busiest first: 25 networks with 50 accounts and more.
      await answers(a, Array.from({ length: 25 }, (_, n) => from(1 + n, 50 + n)).flat());
      await wait(10 * SECOND);
      expect(await networksOf(a)).toHaveLength(10);
      expect(await networksOf(a)).toContain("10.0.25.0/24");
      await wait(20 * SECOND);
      expect(await networksOf(a)).toHaveLength(20);
      await wait(40 * SECOND);
      expect(await networksOf(a)).toHaveLength(25);
      // One alert for each of them.
      expect(alerts.slice(before).sort()).toEqual((await incidentsOf(a)).map(({ id }) => id).sort());
    });

    it("does not tell of a network that the never block list names", async () => {
      const a = await app();
      await block("10.0.1.7/32", a);
      // For the whole Organization, and for another App of it.
      await block("10.99.0.0/24");
      await block("10.0.2.0/24", await app());
      await answers(a, [...from(1, 300), ...from(99 * 256, 60), ...from(2, 50)]);
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.2.0/24"]);
    });

    it("compares with others on a route that a hundred networks use: ten times the fifth of them", async () => {
      // The five busiest made 8 in an hour, a day ago; everybody else one.
      const others = (networks: number) => people([...five(8), ...homes(networks - 5, 200)]);
      const a = await app();
      await earlier(a, [24], () => others(100));
      await answers(a, from(1, 79));
      await wait();
      expect(await networksOf(a)).toEqual([]);
      await answers(a, from(1, 1));
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.1.0/24"]);
      // Of 99 nothing certain follows.
      const b = await app();
      await earlier(b, [24], () => others(99));
      await answers(b, from(1, 50));
      expect(await networksOf(b)).toEqual(["10.0.1.0/24"]);
      // What happens now is no measure: an attack from many data centres would hide itself.
      const c = await app();
      await earlier(c, [1], () => others(100));
      await answers(c, from(1, 50));
      expect(await networksOf(c)).toEqual(["10.0.1.0/24"]);
    });

    it("counts a busy network's best hour, not its week", async () => {
      const a = await app();
      await earlier(a, [24, 48, 72], () => people([...five(6), ...homes(95, 200)]));
      await answers(a, from(1, 59));
      await wait();
      expect(await networksOf(a)).toEqual([]);
      await answers(a, from(1, 1));
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.1.0/24"]);
    });

    it("tells of whoever makes more than all networks of a week are: five prepared ones do not buy silence", async () => {
      const a = await app();
      await earlier(a, [24], () => people([...five(49), ...homes(95, 200)]));
      expect(await networksOf(a)).toEqual([]);
      await answers(a, from(1, 99));
      await wait();
      expect(await networksOf(a)).toEqual([]);
      await answers(a, from(1, 1));
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.1.0/24"]);
    });

    it("tells of a thousand in any case", async () => {
      const a = await app();
      // 1,200 networks, 70 of which made 110 in an hour, a day ago.
      await api.db.owner((q) =>
        q.query(
          `INSERT INTO events (organization_id, event_id, app_id, environment, ts, received_at, type, payload)
           SELECT $1, gen_random_uuid(), $2, 'development', $3, $3, 'request.decision',
             jsonb_set($4::jsonb, '{actor,ip_prefix}', to_jsonb('11.' || net / 256 || '.' || net % 256 || '.0/24'))
           FROM generate_series(1, 1200) AS net, generate_series(1, CASE WHEN net <= 70 THEN 110 ELSE 1 END)`,
          [organizationId, a.appId, new Date(clock.ms - 24 * HOUR), JSON.stringify(stored({ network: 1 }))],
        ),
      );
      await answers(a, from(1, 999));
      await wait();
      expect(await networksOf(a)).toEqual([]);
      await answers(a, from(1, 1));
      await wait();
      expect(await networksOf(a)).toEqual(["10.0.1.0/24"]);
    });
  });

  describe("of many networks", () => {
    it("opens one Incident about the route for a hundred networks that ask for nothing else", async () => {
      const a = await app();
      await answers(a, homes(99));
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      await answers(a, homes(1, 2_000), 50 * MINUTE);
      // The last one may still look around.
      await wait(JUDGED_AFTER_MS - 1);
      expect(await incidentsOf(a)).toEqual([]);
      await wait(1);
      const [incident, ...others] = await incidentsOf(a);
      expect(others).toEqual([]);
      expect(incident).toMatchObject({
        title: "Fake accounts",
        severity: "high",
        ip_prefix: null,
        route: `POST ${SIGN_UP}`,
        detection_count: 1,
      });
      expect(alerts.at(-1)).toBe(incident?.id);
      const { detections } = await detail(incident?.id);
      expect(detections).toEqual([
        expect.objectContaining({ count: 100, networks: FAKE_ACCOUNT_NETWORKS, ip_prefix: null }),
      ]);
    });

    it("counts the accounts of those networks, and their other tries on the same route as nothing else", async () => {
      const a = await app();
      const each = homes(120).flatMap((home): Answer[] => [
        { ...home, method: "GET", status: 200 },
        { ...home, status: 409 },
        home,
        home,
      ]);
      await answers(a, each, 0);
      await wait();
      const [incident] = await incidentsOf(a);
      const { detections } = await detail(incident?.id);
      expect(detections).toEqual([expect.objectContaining({ count: 240, networks: 120 })]);
    });

    it("stays quiet about a sale, whose newcomers open a page first or look around afterwards", async () => {
      const a = await app();
      await answers(a, homes(300).map(page));
      await answers(a, homes(300), 5 * MINUTE);
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      // An advertisement that leads to the form itself: 8 newcomers a second, who look around half a minute later.
      const b = await app();
      for (let second = 0; second < 50; second++) {
        await answers(b, [
          ...(second < 20 ? homes(8, 1_000 + 8 * second) : []),
          ...(second >= 30 ? homes(8, 1_000 + 8 * (second - 30)).map(page) : []),
        ]);
      }
      await wait();
      expect(await incidentsOf(b)).toEqual([]);
      // More than an hour before is another visit; so is one much later.
      const c = await app();
      await answers(c, homes(100).map(page));
      await answers(c, homes(100), 61 * MINUTE);
      await answers(c, homes(100).map(page), 2 * MINUTE);
      await wait();
      expect(await incidentsOf(c)).toHaveLength(1);
    });

    it("waits for a Shield that sends its pages late, and bears a clock that is minutes wrong", async () => {
      const a = await app();
      await answers(a, homes(150));
      await answers(
        a,
        homes(150).map((home) => ({ ...page(home), ts: -45 * SECOND })),
        15 * SECOND,
      );
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      // The pages come from a server whose clock is three minutes ahead, a minute and a half before the form.
      const b = await app();
      await answers(
        b,
        homes(150).map((home) => ({ ...page(home), ts: 3 * MINUTE })),
      );
      await answers(b, homes(150), 90 * SECOND);
      await wait();
      expect(await incidentsOf(b)).toEqual([]);
    });

    it("looks at the newest two hundred requests of a network, however many it sends", async () => {
      const a = await app();
      const [first] = homes(1);
      await answers(a, [page(first as Answer), ...homes(99, 2_000)]);
      await answers(
        a,
        times(199, () => ({ ...(first as Answer), status: 409 })),
      );
      await answers(a, [first as Answer]);
      await wait();
      expect(await incidentsOf(a)).toHaveLength(1);
      // Whoever uses the app a lot afterwards does not push the page out that he opened first.
      const b = await app();
      await answers(b, people(homes(100)));
      const busy = homes(100).flatMap((home) => times(200, () => ({ ...home, status: 409 })));
      await api.db.owner((q) =>
        q.query(
          `INSERT INTO events (organization_id, event_id, app_id, environment, ts, received_at, type, payload)
           SELECT $1, gen_random_uuid(), $2, 'development', $3, $3, 'request.decision', payload
           FROM jsonb_array_elements($4::jsonb) AS payload`,
          [organizationId, b.appId, new Date(clock.ms + JUDGED_AFTER_MS + SECOND), JSON.stringify(busy.map(stored))],
        ),
      );
      await wait(2 * MINUTE);
      expect(await incidentsOf(b)).toEqual([]);
    });

    it("looks for other requests in the same App and Environment only", async () => {
      const [a, b] = [await app(), await app()];
      await answers(b, homes(100).map(page));
      await answers(await inStaging(a), homes(100).map(page));
      await answers(a, homes(100));
      await wait();
      expect(await incidentsOf(a)).toHaveLength(1);
      expect(await incidentsOf(b)).toEqual([]);
    });

    it("takes at least half of the networks: of the newest two hundred, a hundred", async () => {
      const a = await app();
      // An hour of a busy shop, and then an attack: of all 500 networks it is a fifth, of the newest it is half.
      await answers(a, people(homes(300)));
      await answers(a, people(homes(100, 2_000)), 10 * MINUTE);
      await answers(a, homes(99, 3_000), 10 * MINUTE);
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      await answers(a, homes(1, 4_000));
      await wait();
      expect(await incidentsOf(a)).toHaveLength(1);
      // As many newcomers and one more, in the same minute.
      const b = await app();
      await answers(b, [...people(homes(101)), ...homes(100, 3_000)]);
      await wait();
      expect(await incidentsOf(b)).toEqual([]);
    });

    it("compares with the same span at earlier times: three times the median, yesterday or a week ago", async () => {
      const silent = [1, 2, 3, 6, 12];
      const a = await app();
      await earlier(a, silent, () => homes(40));
      await answers(a, homes(119), 0);
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      await answers(a, homes(1, 5_000));
      await wait();
      expect(await incidentsOf(a)).toHaveLength(1);
      for (const hour of [24, 168]) {
        const b = await app();
        await earlier(b, [...silent, hour], (at) => homes(at === hour ? 40 : 2));
        await answers(b, homes(119), 0);
        await wait();
        expect(await incidentsOf(b), String(hour)).toEqual([]);
      }
      // One busy hour does not hide an attack.
      const c = await app();
      await earlier(c, silent, (hour) => homes(hour === 3 ? 90 : 5));
      await answers(c, homes(100), 0);
      await wait();
      expect(await incidentsOf(c)).toHaveLength(1);
    });

    it("tells of an attack for its first day, of nobody twice, and takes for usual what goes on after that", async () => {
      const a = await app();
      const told = async () => (await incidentsOf(a)).map(({ detection_count }) => detection_count);
      const start = clock.ms;
      for (let hour = 0; hour < 24; hour++) {
        clock.ms = start + hour * HOUR;
        await answers(a, homes(120, 1_000 + 120 * hour), 0);
        await wait();
      }
      expect(await told()).toEqual([24]);
      // Within the hour: only what came since is new.
      await answers(a, homes(90, 5_000));
      await wait();
      expect(await told()).toEqual([24]);
      await answers(a, homes(10, 5_500));
      await wait();
      expect(await told()).toEqual([25]);
      const [incident] = await incidentsOf(a);
      expect((await detail(incident?.id)).detections[0]).toMatchObject({ count: 100, networks: 100 });
      for (let hour = 25; hour < 28; hour++) {
        clock.ms = start + hour * HOUR;
        await answers(a, homes(120, 1_000 + 120 * hour), 0);
        await wait();
      }
      expect(await told()).toEqual([25]);
      clock.ms = start + 28 * HOUR;
      await answers(a, homes(360, 8_000), 0);
      await wait();
      expect(await told()).toEqual([26]);
    });

    it("leaves out nobody who came while the others were judged", async () => {
      const a = await app();
      const told = async () => (await incidentsOf(a)).map(({ detection_count }) => detection_count);
      await answers(a, homes(110));
      await answers(a, homes(60, 2_000), MINUTE);
      // The second question was asked with the first of the sixty; the route rests for 20 seconds after it.
      await wait(20 * SECOND);
      expect(await told()).toEqual([1]);
      await answers(a, homes(40, 3_000));
      await wait();
      expect(await told()).toEqual([2]);
      const [incident] = await incidentsOf(a);
      expect((await detail(incident?.id)).detections.map(({ networks }) => networks)).toEqual([100, 110]);
    });

    it("does not count networks of the never block list, and tells of one busy network beside them", async () => {
      const a = await app();
      await block("10.7.208.0/24", a);
      await block("10.98.0.0/24");
      // 2,000 is 10.7.208.
      await answers(a, [...homes(99), ...homes(1, 2_000), ...homes(1, 98 * 256)]);
      await wait();
      expect(await incidentsOf(a)).toEqual([]);
      await answers(a, from(1, 60));
      await wait();
      expect((await incidentsOf(a)).map(({ severity, ip_prefix }) => [severity, ip_prefix]).sort()).toEqual([
        ["high", null],
        ["medium", "10.0.1.0/24"],
      ]);
    });
  });

  async function inStaging(a: App): Promise<App> {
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
    return { ...a, key: generated.key };
  }

  it("keeps routes and Environments apart", async () => {
    const a = await app();
    await answers(a, [...from(1, 40), ...from(1, 40, { route: "/partners/register" })]);
    await answers(a, [...homes(60), ...homes(60, 2_000, { route: "/partners/register" })]);
    await wait();
    expect(await incidentsOf(a)).toEqual([]);
    const staging = await inStaging(a);
    await answers(staging, [...from(1, 45), ...homes(70, 4_000)]);
    await wait();
    expect(await incidentsOf(a)).toEqual([]);
    await answers(staging, from(1, 5), MINUTE);
    await wait();
    expect((await incidentsOf(a)).map(({ environment }) => environment)).toEqual(["staging"]);
  });

  it("asks with an account, then after ten seconds and twice as long up to a minute, and when the last is judged", async () => {
    const a = await app();
    await wait();
    const asked: number[] = [];
    for (let second = 0; second <= 400; second++) {
      const before = reads;
      // An account every second for three minutes, and then nobody.
      if (second <= 180) await answers(a, homes(1, 1_000 + second), second === 0 ? 0 : SECOND);
      else await wait(SECOND);
      if (reads > before) asked.push(second);
    }
    expect(asked).toEqual([0, 10, 30, 70, 130, 190, 255]);
    // A page asks nothing.
    const before = reads;
    await answers(a, homes(50).map(page), HOUR);
    expect(reads).toBe(before);
    // Rested, it begins anew; and so it does when the system's clock was set back.
    for (const after of [HOUR, -HOUR]) {
      asked.length = 0;
      clock.ms += after;
      for (let second = 0; second <= 40; second++) {
        const was = reads;
        await answers(a, homes(1, 2_000 + second), SECOND);
        if (reads > was) asked.push(second);
      }
      expect(asked, String(after)).toEqual([0, 10, 30]);
    }
    // Nothing is left of an Organization that was purged, nor after a stop.
    detector.forget(organizationId);
    expect(detector.trackedKeys()).toBe(0);
    await answers(a, homes(1));
    expect(detector.trackedKeys()).toBeGreaterThan(0);
    stop();
    expect(detector.trackedKeys()).toBe(0);
    detector = createDetector({ db: counting(), bus: api.bus, notifier, now });
    stop = detector.start();
  }, 60_000);

  it("asks one question after the other for an Organization, and by itself when nobody comes any more", async () => {
    let [running, most] = [0, 0];
    const slow: Db = {
      tx: async (scope, fn) => {
        most = Math.max(most, ++running);
        return api.db.tx(scope, fn).finally(() => running--);
      },
      close: () => Promise.resolve(),
    };
    const own = createDetector({ db: slow, bus: api.bus, notifier, now, askEveryMs: 5 });
    const stopOwn = own.start();
    const a = await app();
    await answers(
      a,
      times(60, (n) => ({ network: 1, route: `/${n}/register` })),
    );
    await own.flush();
    expect(most).toBe(1);
    // Of ours only `own` has a clock that ticks.
    stop();
    await answers(a, homes(70));
    await answers(a, homes(70, 2_000));
    clock.ms += JUDGED_AFTER_MS;
    await expect.poll(() => incidentsOf(a)).toHaveLength(1);
    stopOwn();
    detector = createDetector({ db: counting(), bus: api.bus, notifier, now });
    stop = detector.start();
  });

  it("asks once more after an error, and says for the SLO how late what it tells of is", async () => {
    let broken = true;
    const samples: [boolean, number][] = [];
    const slo = { record: (_: string, good: boolean, ms: number) => void samples.push([good, ms]) };
    const failing: Db = {
      tx: (scope, fn) => (broken ? Promise.reject(new Error("connection lost")) : api.db.tx(scope, fn)),
      close: () => Promise.resolve(),
    };
    stop();
    detector = createDetector({ db: failing, bus: api.bus, notifier, now, slo, logger: { info() {}, warn() {} } });
    stop = detector.start();
    const a = await app();
    // An ordinary account that nobody could ask about says nothing.
    await answers(a, from(1, 1));
    expect(samples).toEqual([]);
    await answers(a, from(1, 60));
    broken = false;
    await wait(12 * SECOND);
    expect(await networksOf(a)).toEqual(["10.0.1.0/24"]);
    expect(samples).toEqual([[false, 13 * SECOND]]);
    // In time, each by itself; and those that the first answer had no room for, late.
    samples.length = 0;
    const b = await app();
    const eightEach = times(96, (n) => ({ network: 1 + (n % 12) }));
    for (let round = 0; round < 6; round++) await answers(b, eightEach, 0);
    await wait(10 * SECOND);
    expect(samples).toEqual([]);
    await answers(b, eightEach, 20 * SECOND);
    await wait(40 * SECOND);
    expect(samples).toEqual([
      ...Array.from({ length: 10 }, () => [true, 0]),
      [false, 40 * SECOND],
      [false, 40 * SECOND],
    ]);
    stop();
    detector = createDetector({ db: counting(), bus: api.bus, notifier, now });
    stop = detector.start();
  });

  it("forgets nothing at a restart, and two processes do not tell of the same accounts twice", async () => {
    const a = await app();
    await answers(a, from(1, 60));
    // Another process that hears of the same Events.
    const second = createDetector({ db: counting(), bus: api.bus, notifier, now });
    const stopSecond = second.start();
    await answers(a, from(2, 70), 2 * MINUTE);
    await second.flush();
    stopSecond();
    expect((await incidentsOf(a)).map(({ ip_prefix, detection_count }) => [ip_prefix, detection_count]).sort()).toEqual(
      [
        ["10.0.1.0/24", 1],
        ["10.0.2.0/24", 1],
      ],
    );
    // A new one after a restart, or one that hears of a few: it knows of all.
    await answers(a, [...from(3, 49), ...homes(98)], 2 * MINUTE);
    await wait();
    stop();
    detector = createDetector({ db: counting(), bus: api.bus, notifier, now });
    stop = detector.start();
    await answers(a, [...from(3, 1), ...homes(1, 3_000)], MINUTE);
    await wait();
    expect(await networksOf(a)).toEqual(["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", null]);
  });

  it("shows the accounts as evidence, and lets a network be blocked but no single one of many", async () => {
    const a = await app();
    await answers(a, [
      ...from(1, 60),
      ...from(1, 5, { status: 409 }),
      ...from(1, 5, { route: "/login", status: 200 }),
      ...homes(110),
    ]);
    await wait();
    const [network, many] = (await incidentsOf(a)).sort((x, y) => x.severity.localeCompare(y.severity)).reverse();
    const one = await detail(network?.id);
    expect(one.evidence).toHaveLength(20);
    for (const event of one.evidence) {
      expect(event.request).toMatchObject({ method: "POST", route: SIGN_UP, status: 201 });
      expect(event.actor.ip_prefix).toBe("10.0.1.0/24");
    }
    expect(one.actors).toEqual([expect.objectContaining({ events: 60 })]);
    const body = (target: object, more: object = {}) =>
      json({ target, ttl_s: 3_600, ...more }, { ...bearer(admin), "x-airverse-reason": "Test" });
    const contain = (id: string | undefined, init: RequestInit) =>
      api.app.request(`/v1/incidents/${id}/containments`, init);
    const all = await detail(many?.id);
    expect(all.incident.route).toBe(`POST ${SIGN_UP}`);
    expect(all.evidence).toHaveLength(20);
    for (const event of all.evidence) expect(event.request).toMatchObject({ route: SIGN_UP, status: 201 });
    const actor = { kind: "actor", ip_hash: all.actors[0]?.ip_hash };
    expect((await expectProblem(await contain(many?.id, body(actor)), 409)).reason).toBe("containment-not-applicable");
    const blocked = await contain(network?.id, body({ kind: "prefix" }, { confirm_prefix: "10.0.1.0/24" }));
    expect(blocked.status).toBe(201);
  });
});
