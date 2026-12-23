import { setTimeout as sleep } from "node:timers/promises";
import {
  EXAMPLE_SHIELD_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  type ShieldEvent,
} from "@antireverse/protocol";
import { actorHash } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { matchingRules, REPLAY_SQL } from "../src/detect/rules.ts";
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

// Slice 41, D-295: copies of a signed request. A browser or a proxy sends a request again when the connection breaks, and
// hardly ever once it has an answer. Shield says of each copy which one it is, and how many others were answered. Events
// go through ingest, as Shield sends them. When they are told, and how many at a time: `detect-copies.test.ts`.

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const SECOND = 1_000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const ORDERS = "/api/orders";
const RULE_ID = "rul_aaaaaaaaaaaaaaaaaaaaaaaa";
const REFUSED = { action: "block", mode: "enforce", rule_id: RULE_ID } as const;
const CONTAINED = { ...REFUSED, rule_id: null, containment_id: "cnt_aaaaaaaaaaaaaaaaaaaaaaaa" } as const;
const PATCHED = { ...REFUSED, rule_id: null, patch_id: "vp_fixture_range_query" } as const;

interface App {
  appId: string;
  key: string;
}
interface Copy {
  /** Null: Shield did not know the address. */
  network: number | null;
  /** The last number of the address. */
  host?: number;
  copy?: number;
  others?: number;
  status?: NonNullable<ShieldEvent["signature"]>["status"];
  route?: string;
  method?: ShieldEvent["request"]["method"];
  decision?: Partial<ShieldEvent["decision"]>;
}

const networkOf = (network: number) => `10.${Math.floor(network / 256)}.${network % 256}`;
const prefixOf = (network: number) => `${networkOf(network)}.0/24`;
const stored = (sent: Copy): ShieldEvent => {
  const { network, copy, others, status = "replayed", route = ORDERS, method = "POST", decision = {} } = sent;
  return {
    ...EXAMPLE_SHIELD_EVENT,
    signals: [],
    request: { method, route, status: decision.action === "block" ? 403 : 201, latency_ms: 1 },
    decision: { ...EXAMPLE_SHIELD_EVENT.decision, action: "allow", rule_id: null, limit_rule_id: null, ...decision },
    actor: { ip_prefix: network === null ? null : prefixOf(network), ip_hash: null },
    signature: {
      status,
      body: status === "missing" ? null : "checked",
      ...(copy === undefined ? {} : { copy }),
      ...(others === undefined ? {} : { others_answered: others }),
    },
  };
};
/** The second to the `count`th request with one signature, each sent after an answer. */
const after = (network: number, count: number, over: Partial<Copy> = {}): Copy[] =>
  Array.from({ length: count - 1 }, (_, n) => ({ network, copy: n + 2, others: n + 1, ...over }));
/** The same, each sent because the connection of the one before broke. */
const broken = (network: number, count: number, over: Partial<Copy> = {}): Copy[] =>
  after(network, count, over).map((sent) => ({ ...sent, others: 0 }));

/** Whether each counts toward the rule, by its numbers. */
const COUNTED: readonly [Copy, boolean][] = [
  [{ network: 1, copy: 2, others: 1 }, true],
  [{ network: 1, copy: 2, others: 9 }, true],
  [{ network: null, copy: 2, others: 1 }, true],
  [{ network: 1, copy: 2, others: 1, decision: REFUSED }, true],
  [{ network: 1, copy: 2, others: 0 }, false],
  [{ network: 1, copy: 7, others: 0 }, false],
  [{ network: 1, copy: 9, others: 0 }, false],
  [{ network: 1, copy: 10, others: 0 }, true],
  // A block that works, and an exploit attempt; not a patch that could not look into the body.
  [{ network: 1, copy: 3, others: 2, decision: CONTAINED }, false],
  [{ network: 1, copy: 3, others: 2, decision: PATCHED }, false],
  [{ network: 1, copy: 3, others: 2, decision: { ...PATCHED, action: "allow", patch_body: "unchecked" } }, true],
  // A Shield of before this slice.
  [{ network: 1 }, false],
  [{ network: 1, decision: REFUSED }, false],
  [{ network: 1, status: "valid" }, false],
  [{ network: 1, status: "stale" }, false],
  [{ network: 1, status: "invalid" }, false],
  [{ network: 1, status: "missing" }, false],
];

describe("which requests count as copies", () => {
  const rulesOf = (sent: Copy) =>
    matchingRules({
      ...stored(sent),
      organization_id: "org_0123456789abcdef01234567",
      app_id: "app_89abcdef0123456789abcdef",
      environment: "development",
      received_at: "2026-11-12T12:00:00.000Z",
    }).map(({ key }) => key);

  it("takes a copy after another was answered, or the tenth", () => {
    for (const [sent, counts] of COUNTED)
      expect(rulesOf(sent).includes("replayed-request"), JSON.stringify(sent)).toBe(counts);
  });

  it("a refused one is a blocked request as well: the Detector counts it there unless it is told of here", () => {
    expect(rulesOf({ network: 1, copy: 3, others: 2, decision: REFUSED })).toEqual([
      "blocked-burst",
      "replayed-request",
    ]);
    expect(rulesOf({ network: 1, copy: 3, others: 0, decision: REFUSED })).toEqual(["blocked-burst"]);
    expect(rulesOf({ network: 1, decision: REFUSED })).toEqual(["blocked-burst"]);
    expect(rulesOf({ network: 1, status: "stale", decision: REFUSED })).toEqual(["blocked-burst"]);
  });
});

describe("Replayed request", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: () => void;
  let admin: string;
  let organizationId: string;
  const alerts: string[] = [];
  const notifier = { incidentOpened: (incident: Incident) => void alerts.push(incident.id) };

  beforeAll(async () => {
    api = await makeTestApi({ now });
    detector = createDetector({ db: api.db, bus: api.bus, notifier, now });
    stop = detector.start();
    const created = await createOrganization(api, "Organization");
    [admin, organizationId] = [created.admin_key.key, created.organization.id];
  });
  afterAll(async () => {
    stop();
    await api.close();
  });

  async function app(): Promise<App> {
    clock.ms += 24 * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }
  /** They arrive one by one, `gap` ms apart. */
  async function send(a: App, list: readonly Copy[], gap = SECOND): Promise<void> {
    for (const sent of list) {
      clock.ms += gap;
      const event = stored(sent);
      const hash = sent.network === null ? null : actorHash(a.key, `${networkOf(sent.network)}.${sent.host ?? 7}`);
      const one = {
        ...event,
        event_id: uuidv7(clock.ms),
        ts: now().toISOString(),
        actor: { ...event.actor, ip_hash: hash },
      } satisfies ShieldEvent;
      expect((await api.app.request("/v1/events", json(batchOf([one]), bearer(a.key)))).status).toBe(202);
    }
    await detector.flush();
  }
  async function incidentsOf(a: App): Promise<Incident[]> {
    const res = await api.app.request(`/v1/incidents?app_id=${a.appId}`, { headers: bearer(admin) });
    return ListIncidentsResponseSchema.parse(await res.json()).incidents;
  }
  async function detail(id: string | undefined) {
    const res = await api.app.request(`/v1/incidents/${id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  }

  it("asks PostgreSQL the same question as the Detector, and the index holds the same Events", async () => {
    const { rows } = await api.db.owner((q) =>
      q.query<{ predicate: string }>(
        "SELECT pg_get_expr(indpred, indrelid) AS predicate FROM pg_index WHERE indexrelid = 'events_copies'::regclass",
      ),
    );
    // As stored before this slice, and before there were signatures.
    const older: unknown[] = [{ ...stored({ network: 1 }), signature: null }, { request: {} }];
    for (const condition of [REPLAY_SQL, rows[0]?.predicate ?? "false"]) {
      const { rows: said } = await api.db.owner((q) =>
        q.query<{ holds: boolean | null }>(
          `SELECT ${condition} AS holds FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS e(payload, n) ORDER BY n`,
          [JSON.stringify([...COUNTED.map(([sent]) => stored(sent)), ...older])],
        ),
      );
      expect(said.map(({ holds }) => holds === true)).toEqual([...COUNTED.map(([, counts]) => counts), false, false]);
    }
  });

  it("opens an Incident about the route at the third request with one signature", async () => {
    const a = await app();
    await send(a, after(1, 2));
    expect(await incidentsOf(a)).toEqual([]);
    const before = alerts.length;
    await send(a, [{ network: 1, copy: 3, others: 2 }]);
    const [incident, ...others] = await incidentsOf(a);
    expect(others).toEqual([]);
    expect(incident).toMatchObject({
      rule: "replayed-request",
      title: "Replayed request",
      severity: "high",
      status: "open",
      ip_prefix: null,
      route: `POST ${ORDERS}`,
      detection_count: 1,
    });
    expect(alerts.slice(before)).toEqual([incident?.id]);
    const { detections, evidence, actors } = await detail(incident?.id);
    expect(detections).toMatchObject([{ ip_prefix: prefixOf(1), route: `POST ${ORDERS}`, count: 2, networks: null }]);
    expect(evidence.map(({ signature }) => signature?.copy)).toEqual([3, 2]);
    expect(actors).toMatchObject([{ events: 2 }]);
  });

  it("says nothing of a browser that sends a request seven times because each connection breaks", async () => {
    const a = await app();
    for (let i = 0; i < 5; i++) await send(a, broken(1, 7));
    expect(await incidentsOf(a)).toEqual([]);
  });

  it("nor of an answer that was lost on the way, now and then", async () => {
    const a = await app();
    // Two of one client within an hour, and one each of many clients of one network.
    for (let i = 0; i < 6; i++) await send(a, after(1, 2), 31 * MINUTE);
    for (let host = 1; host <= 20; host++) await send(a, after(2, 2, { host }));
    // On another route the count is another one.
    await send(a, [...after(3, 2), ...after(3, 2, { route: "/api/cart" }), ...after(3, 2, { method: "PUT" })]);
    expect(await incidentsOf(a)).toEqual([]);
  });

  it("tells of a client that sends copies of three requests on one route within an hour", async () => {
    const a = await app();
    await send(a, [...after(1, 2), ...after(1, 2)], 29 * MINUTE);
    expect(await incidentsOf(a)).toEqual([]);
    await send(a, after(1, 2), MINUTE);
    expect(await incidentsOf(a)).toMatchObject([{ route: `POST ${ORDERS}`, detection_count: 1 }]);
  });

  it("tells of the tenth copy, though each connection was dropped before the answer", async () => {
    const a = await app();
    await send(a, broken(1, 9));
    expect(await incidentsOf(a)).toEqual([]);
    await send(a, [{ network: 1, copy: 10, others: 0 }]);
    const [incident] = await incidentsOf(a);
    expect(incident).toMatchObject({ rule: "replayed-request" });
    expect((await detail(incident?.id)).evidence.map(({ signature }) => signature?.copy)).toEqual([10]);
  });

  /** What the Incidents say, newest first: the rule, what it is about, and the counts of its Detections. */
  async function told(a: App) {
    const list = await incidentsOf(a);
    return Promise.all(
      list.map(async ({ id, rule, route, ip_prefix }) => {
        const { detections, evidence, actors } = await detail(id);
        const counts = detections.map(({ count }) => count);
        return {
          rule,
          about: route ?? ip_prefix,
          sum: counts.reduce((sum, count) => sum + count, 0),
          counts,
          evidence: evidence.length,
          actors: actors.reduce((sum, { events }) => sum + events, 0),
        };
      }),
    );
  }
  const rested = async () => {
    clock.ms += MINUTE;
    await detector.flush();
  };

  it("tells all of an attack, though no copy comes any more when the first minute is over", async () => {
    for (const decision of [{}, REFUSED]) {
      const a = await app();
      await send(a, after(1, 501, { decision }), 110);
      expect(await told(a)).toMatchObject([{ counts: [2], actors: 2 }]);
      await rested();
      expect(await told(a)).toEqual([
        { rule: "replayed-request", about: `POST ${ORDERS}`, sum: 500, counts: [498, 2], evidence: 20, actors: 500 },
      ]);
    }
  }, 60_000);

  it("gathers all networks of a route in one Incident, and names the ten that sent the most", async () => {
    const a = await app();
    for (let network = 1; network <= 14; network++) await send(a, after(network, network + 2), 100);
    await rested();
    const [incident, ...others] = await incidentsOf(a);
    expect(others).toEqual([]);
    const { detections } = await detail(incident?.id);
    const counts = new Map(detections.map(({ ip_prefix, count }) => [ip_prefix, count]));
    expect(detections).toHaveLength(12);
    // The first Detection had two of network 1; without a network: 2, 3, 4 and the smallest left.
    expect(counts.get(prefixOf(14))).toBe(15);
    expect(counts.get(null)).toBe(3 + 4 + 5);
    // Another route has its own.
    await send(a, after(1, 3, { route: "/api/refunds" }));
    expect((await incidentsOf(a)).map(({ route }) => route).sort()).toEqual([`POST ${ORDERS}`, "POST /api/refunds"]);
  });

  it("shows the copies of its own route alone", async () => {
    const a = await app();
    await send(a, [...after(1, 4), ...after(2, 5, { route: "/api/refunds" }), ...after(1, 2, { method: "PUT" })], 10);
    await rested();
    expect(await told(a)).toEqual([
      { rule: "replayed-request", about: "POST /api/refunds", sum: 4, counts: [2, 2], evidence: 4, actors: 4 },
      { rule: "replayed-request", about: `POST ${ORDERS}`, sum: 3, counts: [1, 2], evidence: 3, actors: 3 },
    ]);
  });

  async function resolve(a: App) {
    const [incident] = await incidentsOf(a);
    const init = { ...json({ status: "resolved" }, bearer(admin)), method: "PATCH" };
    expect((await api.app.request(`/v1/incidents/${incident?.id}`, init)).status).toBe(200);
  }

  it("does not open again what was resolved: neither for earlier copies, nor for one more", async () => {
    const a = await app();
    await send(a, after(1, 40), 200);
    await resolve(a);
    const before = alerts.length;
    await rested();
    await send(a, after(1, 2), 3 * MINUTE);
    await rested();
    expect(await incidentsOf(a)).toMatchObject([{ status: "resolved" }]);
    expect(alerts.length).toBe(before);
    // Whoever goes on is told of again.
    await send(a, [...after(1, 2), ...after(1, 2)]);
    await rested();
    expect(await incidentsOf(a)).toMatchObject([{ status: "open" }, { status: "resolved" }]);
    expect(alerts.length).toBe(before + 1);
  });

  it("begins anew after an Incident was resolved: one copy opens nothing", async () => {
    const a = await app();
    await send(a, after(1, 200), 250);
    await rested();
    await resolve(a);
    await send(a, after(1, 2), 40 * MINUTE);
    await rested();
    expect(await incidentsOf(a)).toMatchObject([{ status: "resolved" }]);
  });

  it("opens one Incident for many captured requests that Shield refused, and none for a burst", async () => {
    const a = await app();
    await send(a, after(1, 60, { decision: REFUSED }));
    const b = await app();
    for (let i = 0; i < 60; i++) await send(b, after(1, 2, { decision: REFUSED }));
    for (const one of [a, b]) expect(await told(one)).toMatchObject([{ rule: "replayed-request" }]);
  });

  it("takes the first copies of a client out of the burst when it is told of", async () => {
    const a = await app();
    for (let host = 1; host <= 10; host++) {
      for (let i = 0; i < 3; i++) await send(a, after(1, 2, { host, decision: REFUSED }));
    }
    const b = await app();
    for (let n = 0; n < 20; n++) await send(b, after(1, 3, { route: `/api/r${n}`, decision: REFUSED }));
    for (const one of [a, b]) {
      expect([...new Set((await incidentsOf(one)).map(({ rule }) => rule))]).toEqual(["replayed-request"]);
    }
  });

  it("counts refused copies toward the burst of a network where they are too few for a client or a route", async () => {
    const a = await app();
    for (let n = 0; n < 24; n++) await send(a, after(1, 2, { route: `/api/r${n}`, decision: REFUSED }));
    const b = await app();
    for (let n = 0; n < 40; n++) await send(b, after(1, 2, { host: 1 + (n % 20), decision: REFUSED }));
    expect([await told(a), await told(b)]).toMatchObject([
      [{ rule: "blocked-burst", about: prefixOf(1), counts: [20], evidence: 20 }],
      [{ rule: "blocked-burst", about: prefixOf(1), counts: [20, 20], evidence: 20 }],
    ]);
  });

  it("says nothing of the copies of a client that is blocked", async () => {
    const a = await app();
    await send(a, after(1, 3));
    const before = alerts.length;
    await send(a, after(1, 31, { decision: CONTAINED, route: "(unmatched)" }));
    await rested();
    expect(alerts.length).toBe(before);
    expect(await told(a)).toMatchObject([{ about: `POST ${ORDERS}`, sum: 2 }]);
  });

  it("counts a copy of a client whose address Shield does not know", async () => {
    const a = await app();
    const unknown = after(1, 3).map((sent) => ({ ...sent, network: null }));
    await send(a, unknown);
    const [incident] = await incidentsOf(a);
    expect(incident).toMatchObject({ rule: "replayed-request", ip_prefix: null });
    expect((await detail(incident?.id)).detections).toMatchObject([{ ip_prefix: null, count: 2 }]);
  });

  it("the copies of many routes and clients push out no window of another rule", async () => {
    const small = createDetector({ db: api.db, bus: api.bus, notifier, now, maxKeys: 4, maxKeysPerOrg: 4 });
    const stopSmall = small.start();
    try {
      const a = await app();
      const blocked = (count: number) => Array.from({ length: count }, () => ({ network: 9, decision: REFUSED }));
      await send(a, blocked(19), 1);
      for (let host = 1; host <= 10; host++) await send(a, after(1, 2, { host }), 1);
      const before = alerts.length;
      await send(a, blocked(1), 1);
      await small.flush();
      // Both Detectors tell of it.
      expect(alerts.length).toBeGreaterThan(before);
      expect((await incidentsOf(a)).map(({ rule, detection_count }) => [rule, detection_count])).toEqual([
        ["blocked-burst", 2],
      ]);
      expect(small.trackedKeys()).toBeLessThanOrEqual(12);
    } finally {
      stopSmall();
    }
  });

  describe("what a route holds while it rests", () => {
    const ordered = async (a: App) => (await told(a)).flatMap(({ counts }) => counts);
    /** A Detector of its own beside the one of all tests; that one hears of nothing. */
    async function alone(
      deps: Partial<Parameters<typeof createDetector>[0]>,
      act: (own: Detector, stop: () => void) => Promise<void>,
    ) {
      stop();
      const own = createDetector({ db: api.db, bus: api.bus, notifier, now, ...deps });
      const stopOwn = own.start();
      try {
        await act(own, stopOwn);
      } finally {
        stopOwn();
        await own.flush();
        stop = detector.start();
      }
    }
    const until = async (a: App, counts: number[]) => {
      for (let i = 0; i < 200 && (await ordered(a)).length < counts.length; i++) await sleep(10);
      expect(await ordered(a)).toEqual(counts);
    };

    it("is told by the clock of the Detector, though nobody asks", async () => {
      await alone({ askEveryMs: 10 }, async (own) => {
        const a = await app();
        await send(a, after(1, 20), 10);
        await until(a, [2]);
        expect(own.trackedKeys()).toBe(2);
        clock.ms += MINUTE;
        await until(a, [17, 2]);
      });
    });

    it("is told when the Detector stops, and dropped with the Organization", async () => {
      await alone({}, async (own, stopOwn) => {
        const a = await app();
        await send(a, after(1, 20), 10);
        stopOwn();
        await own.flush();
        expect(await ordered(a)).toEqual([17, 2]);
      });
      await alone({}, async (own) => {
        const a = await app();
        await send(a, after(1, 20), 10);
        await own.flush();
        own.forget(organizationId);
        expect(own.trackedKeys()).toBe(0);
        clock.ms += MINUTE;
        await own.flush();
        expect(await ordered(a)).toEqual([2]);
      });
    });

    it("counts for the SLO from the end of the rest, and a write that failed against it", async () => {
      const seen: [good: boolean, ms: number][] = [];
      const slo = { record: (_slo: unknown, good: boolean, ms: number) => void seen.push([good, ms]) };
      let failing = false;
      const db: TestApi["db"] = Object.create(api.db, {
        tx: {
          value: (...args: Parameters<TestApi["db"]["tx"]>) =>
            failing ? Promise.reject(new Error("no connection")) : api.db.tx(...args),
        },
      });
      await alone({ db, slo, logger: { info() {}, warn() {} } }, async (own) => {
        const a = await app();
        await send(a, after(1, 20), 10);
        await own.flush();
        clock.ms += MINUTE + 3_000;
        failing = true;
        await own.flush();
        failing = false;
        clock.ms += MINUTE;
        await own.flush();
        expect(await ordered(a)).toEqual([17, 2]);
      });
      expect(seen.map(([good]) => good)).toEqual([true, false, true]);
      expect(seen[1]?.[1]).toBeLessThan(4_000);
    });
  });

  it("an Admin can block an Actor of the evidence, and no network", async () => {
    const a = await app();
    await send(a, after(1, 3));
    const [incident] = await incidentsOf(a);
    const { actors } = await detail(incident?.id);
    const contain = (target: object, more = {}) =>
      api.app.request(
        `/v1/incidents/${incident?.id}/containments`,
        json({ target, ttl_s: 3_600, ...more }, { ...bearer(admin), "x-airverse-reason": "Copies orders" }),
      );
    const network = await contain({ kind: "prefix" }, { confirm_prefix: prefixOf(1) });
    expect((await expectProblem(network, 409)).reason).toBe("containment-not-applicable");
    expect((await contain({ kind: "actor", ip_hash: actors[0]?.ip_hash })).status).toBe(201);
  });
});
