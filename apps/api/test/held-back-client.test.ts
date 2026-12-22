// Slice 33c, D-285: a client that keeps trying after a login protection throttled it counts toward "Failed sign-in
// burst", so that an App with a login protection is told what an App without one is told. Events go through ingest.
import {
  DETECTION_RULES,
  EXAMPLE_SHIELD_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  type ShieldEvent,
} from "@antireverse/protocol";
import { actorHash } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  json,
  makeTestApi,
  publishPolicy,
  type TestApi,
  uuidv7,
} from "./helpers.ts";

const T0 = Date.parse("2026-11-12T12:00:00.000Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const LOGIN = "rul_0123456789abcdef01234567";
const OTHER_LIMIT = "rul_89abcdef0123456789abcdef";
const PREFIX = "203.0.113.0/24";
const BURST = DETECTION_RULES.find((rule) => rule.key === "failed-signin-burst")?.threshold ?? 0;

type Decision = Partial<ShieldEvent["decision"]>;
interface Login {
  status: number;
  decision: Decision;
  client?: number;
  route?: string;
  /** Of a Shield from before `limit_rule_id`: without that member. */
  older?: boolean;
  /** Another network than `PREFIX`. */
  prefix?: string;
}
interface App {
  appId: string;
  key: string;
}

/** `n` logins that failed at the app, before the limit. */
const failures = (n: number, client = 7): Login[] =>
  Array.from({ length: n }, () => ({ status: 401, decision: { limit_rule_id: LOGIN }, client }));
/** `n` logins over the limit: answered by Shield in enforce mode, by the app (with `status`) in monitor mode. */
const throttled = (n: number, mode: "enforce" | "monitor" = "enforce", client = 7, status = 401): Login[] =>
  Array.from({ length: n }, () => ({
    status: mode === "enforce" ? 429 : status,
    decision: { action: "throttle", mode, rule_id: LOGIN, limit_rule_id: LOGIN },
    client,
  }));
/** `n` logins that failed on a route without a login protection. */
const unprotected = (n: number, client = 7): Login[] =>
  Array.from({ length: n }, () => ({ status: 401, decision: { limit_rule_id: null }, client, route: "/admin" }));

describe("a client that a login protection holds back", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: () => void;
  let admin: string;

  beforeAll(async () => {
    api = await makeTestApi({ now });
    // The Detector counts a batch a moment after it was received.
    const counted = () => new Date(clock.ms + 20);
    detector = createDetector({ db: api.db, bus: api.bus, notifier: { incidentOpened: () => {} }, now: counted });
    stop = detector.start();
    admin = (await createOrganization(api, "Organization")).admin_key.key;
  });
  afterAll(async () => {
    stop();
    await api.close();
  });

  /** An App, at the start of a fixed window of five minutes. */
  async function app(): Promise<App> {
    clock.ms = (Math.floor(clock.ms / HOUR) + 1) * HOUR;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    return { appId: created.app.id, key: created.shield_key.key };
  }
  /** Sends the logins one after the other, `every` ms apart, and lets the Detector finish. `ts`: their own time. */
  async function send(a: App, logins: readonly Login[], every = 100, ts?: number): Promise<void> {
    for (let from = 0; from < logins.length; from += 100) {
      const events = logins
        .slice(from, from + 100)
        .map(({ status, decision, client = 7, route = "/login", older, prefix = PREFIX }) => {
          clock.ms += every;
          const { limit_rule_id: stamp = null, ...unstamped } = { ...EXAMPLE_SHIELD_EVENT.decision, ...decision };
          return {
            ...EXAMPLE_SHIELD_EVENT,
            event_id: uuidv7(clock.ms),
            ts: new Date(ts ?? clock.ms).toISOString(),
            request: { method: "POST", route, status, latency_ms: 1 },
            decision: older ? unstamped : { ...unstamped, limit_rule_id: stamp },
            actor: { ip_prefix: prefix, ip_hash: actorHash(a.key, `203.0.113.${client}`) },
          } satisfies ShieldEvent;
        });
      const res = await api.app.request("/v1/events", json(batchOf(events), bearer(a.key)));
      expect(res.status).toBe(202);
      await detector.flush();
    }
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

  for (const mode of ["enforce", "monitor"] as const) {
    it(`opens a Medium Failed sign-in burst when it tries on, in ${mode} mode`, async () => {
      const a = await app();
      // Ten failures, the first throttle, and one short of the threshold.
      await send(a, [...failures(10), ...throttled(1 + BURST - 1, mode)]);
      expect(await incidentsOf(a)).toEqual([]);
      await send(a, throttled(1, mode));
      const [incident, ...others] = await incidentsOf(a);
      expect(others).toEqual([]);
      expect(incident).toMatchObject({ rule: "failed-signin-burst", severity: "medium", ip_prefix: PREFIX });
      const { detections, evidence, actors } = await detail(incident);
      expect(detections).toMatchObject([{ count: BURST }]);
      expect(evidence.length).toBeGreaterThan(0);
      expect(evidence.every((event) => event.decision.action === "throttle")).toBe(true);
      // Each counted login once, and not the client's first throttle, which "Credential stuffing" counts.
      expect(actors).toEqual([{ ip_hash: actorHash(a.key, "203.0.113.7"), events: BURST }]);
    });
  }

  it("shows as evidence what it counted: no first throttle of another client, no login that the app accepted", async () => {
    const a = await app();
    await send(a, [
      ...failures(10),
      ...throttled(1 + 15, "monitor"),
      ...throttled(1, "monitor", 8),
      ...throttled(5, "monitor", 7, 200),
      ...failures(3, 9),
      ...throttled(BURST - 15, "monitor"),
    ]);
    const [incident] = await incidentsOf(a);
    expect(incident?.rule).toBe("failed-signin-burst");
    const { detections, evidence, actors } = await detail(incident);
    expect(detections).toMatchObject([{ count: BURST }]);
    expect(actors).toEqual([{ ip_hash: actorHash(a.key, "203.0.113.7"), events: BURST }]);
    expect(evidence.every((event) => event.request.status === 401 && event.decision.action === "throttle")).toBe(true);
  });

  it("does not count a login that the app accepted in monitor mode, nor a plain request limit", async () => {
    const a = await app();
    await send(a, [...failures(10), ...throttled(100, "monitor", 7, 200)]);
    expect(await incidentsOf(a)).toEqual([]);
    const plain = { action: "throttle", mode: "enforce", rule_id: OTHER_LIMIT } as const;
    await send(
      a,
      Array.from({ length: 100 }, () => ({ status: 429, decision: { ...plain, limit_rule_id: LOGIN } })),
    );
    await send(
      a,
      Array.from({ length: 100 }, () => ({ status: 429, decision: { ...plain, limit_rule_id: null } })),
    );
    expect(await incidentsOf(a)).toEqual([]);
  });

  it("counts a client's first throttle of each window toward Credential stuffing only: a wave opens one Incident", async () => {
    const a = await app();
    // Fifty clients, each throttled once: the wave, and no login that anybody repeated.
    await send(a, Array.from({ length: 50 }, (_, n) => throttled(1, "enforce", n)).flat());
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    // A new window, not yet a new wave: again each client's first is no repeat.
    const b = await app();
    for (let window = 0; window < 3; window++) {
      await send(b, Array.from({ length: 20 }, (_, n) => throttled(1, "enforce", n)).flat());
      clock.ms += 5 * MINUTE;
    }
    expect(await rulesOf(b)).toEqual([]);
  });

  it("shows a client's first throttle of each window as evidence of Credential stuffing, and of no burst", async () => {
    // Both attacks lie over the edge of two fixed windows.
    const a = await app();
    clock.ms += 4.5 * MINUTE;
    await send(a, throttled(1 + 15));
    clock.ms += MINUTE;
    await send(a, throttled(1 + BURST - 15));
    const [burst] = await incidentsOf(a);
    expect(burst?.rule).toBe("failed-signin-burst");
    expect((await detail(burst)).actors).toEqual([{ ip_hash: actorHash(a.key, "203.0.113.7"), events: BURST }]);
    const b = await app();
    const each = Array.from({ length: 25 }, (_, n) => throttled(2, "enforce", n)).flat();
    clock.ms += 4.5 * MINUTE;
    await send(b, each);
    clock.ms += MINUTE;
    await send(b, each);
    const wave = (await incidentsOf(b)).find(({ rule }) => rule === "credential-stuffing");
    const { detections, actors } = await detail(wave);
    expect(detections).toMatchObject([{ count: 50 }]);
    expect(actors.map(({ events }) => events)).toEqual(Array(10).fill(2));
  });

  it("counts none while a wave of the same network goes on, however long", async () => {
    const a = await app();
    // Six addresses that all go on: each fails ten more logins every five minutes.
    for (let window = 0; window < 6; window++) {
      const start = clock.ms;
      const six = [0, 1, 2, 3, 4, 5];
      for (let n = 0; n < 10; n++)
        await send(
          a,
          six.flatMap((client) => failures(1, client)),
        );
      for (let n = 0; n < 40; n++)
        await send(
          a,
          six.flatMap((client) => throttled(1, "enforce", client)),
        );
      clock.ms = start + 5 * MINUTE + 1_000;
    }
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
  });

  it("opens one Incident for a wave that goes on in monitor mode, where no client gets back under its limit", async () => {
    const a = await app();
    const six = [0, 1, 2, 3, 4, 5];
    await send(a, Array.from({ length: 10 }, () => six.flatMap((client) => failures(1, client))).flat());
    // Half an hour, each client every five seconds: the wave is not reached again, but it is still the wave.
    for (let round = 0; round < 360; round++) {
      await send(
        a,
        six.flatMap((client) => throttled(1, "monitor", client)),
        5_000 / 6,
      );
    }
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    // One client is left. After ten minutes alone it is told, whatever others of its network do: they sign in, and
    // mistype a password now and then.
    const others = [{ status: 200, decision: { limit_rule_id: LOGIN }, client: 50 }, ...failures(1, 51)];
    for (let round = 0; round < 120 + 60; round++) {
      await send(a, throttled(1, "monitor", 0), 5_000);
      if (round % 40 === 20) await send(a, others, 0);
    }
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    for (let round = 0; round < 60; round++) await send(a, throttled(1, "monitor", 0), 5_000);
    expect(await rulesOf(a)).toEqual(["credential-stuffing", "failed-signin-burst"]);
  }, 60_000);

  it("counts a late login toward one of the two rules only", async () => {
    // Both logins are of one window by their own time, the second arrives more than five minutes after the first.
    const a = await app();
    await send(a, unprotected(BURST - 1));
    const late = clock.ms;
    await send(a, throttled(1));
    clock.ms += 5 * MINUTE;
    await send(a, unprotected(BURST - 1), 0);
    await send(a, throttled(1), 0, late + 1_000);
    expect(await rulesOf(a)).toEqual([]);
  });

  it("shows no login of the wave as evidence of what else the network did", async () => {
    const a = await app();
    const both = () => [...unprotected(1, 99), ...throttled(5, "enforce", 1)];
    // The first of them arrive in the batch that opens the wave's Incident.
    await send(a, [...unprotected(1, 99), ...[0, 1, 2, 3, 4].flatMap((client) => failures(10, client)), ...both()]);
    await send(a, Array.from({ length: BURST - 2 }, both).flat());
    const burst = (await incidentsOf(a)).find(({ rule }) => rule === "failed-signin-burst");
    const { detections, evidence, actors } = await detail(burst);
    expect(detections).toMatchObject([{ count: BURST }]);
    expect(actors).toEqual([{ ip_hash: actorHash(a.key, "203.0.113.99"), events: BURST }]);
    expect(evidence.every((event) => event.request.route === "/admin")).toBe(true);
    // The wave of one network takes nothing from the evidence of another.
    await send(
      a,
      throttled(1 + BURST).map((login) => ({ ...login, prefix: "198.51.100.0/24" })),
    );
    const other = (await incidentsOf(a)).find(({ ip_prefix }) => ip_prefix === "198.51.100.0/24");
    expect(other?.rule).toBe("failed-signin-burst");
    expect((await detail(other)).actors).toMatchObject([{ events: BURST }]);
  });

  it("judges an older Shield's logins the same way: repeats count, a client's first does not, nor does a wave", async () => {
    const olderApp = async () => {
      const a = await app();
      const policy = await publishPolicy(api, admin, a.appId, "development", [
        {
          name: "Login protection",
          path: "/login",
          methods: ["POST"],
          action: "throttle",
          mode: "enforce",
          limit: { requests: 10, window_s: 300, key: "ip", count: "failures" },
        },
      ]);
      const ruleId = policy.rules[0]?.id ?? null;
      // The Policy version says what the Rule is.
      const sent = (logins: Login[]) =>
        send(
          a,
          logins.map((login) => ({
            ...login,
            older: true,
            decision: {
              ...login.decision,
              policy_version: policy.version,
              ...(login.decision.action === "throttle" ? { rule_id: ruleId } : {}),
            },
          })),
        );
      return { a, sent };
    };
    const { a, sent } = await olderApp();
    await sent([...failures(10), ...throttled(1 + BURST - 1)]);
    expect(await incidentsOf(a)).toEqual([]);
    await sent(throttled(1));
    const [incident] = await incidentsOf(a);
    expect(incident?.rule).toBe("failed-signin-burst");
    expect((await detail(incident)).actors).toEqual([{ ip_hash: actorHash(a.key, "203.0.113.7"), events: BURST }]);
    const wave = await olderApp();
    await wave.sent([0, 1, 2, 3, 4].flatMap((client) => failures(10, client)));
    await wave.sent(throttled(100));
    expect(await rulesOf(wave.a)).toEqual(["credential-stuffing"]);
  });

  it("counts again ten minutes after the wave, and at once for another network's or App's client", async () => {
    const [a, b] = [await app(), await app()];
    await send(
      a,
      [0, 1, 2, 3, 4].flatMap((client) => failures(10, client)),
    );
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    const reached = clock.ms;
    await send(b, throttled(1 + BURST));
    expect(await rulesOf(b)).toEqual(["failed-signin-burst"]);
    clock.ms = reached + 10 * MINUTE - 1;
    await send(a, throttled(1 + BURST), 0);
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    clock.ms = reached + 10 * MINUTE;
    await send(a, throttled(BURST), 0);
    expect(await rulesOf(a)).toEqual(["credential-stuffing", "failed-signin-burst"]);
  });

  it("always counts failed logins of a route without a login protection, also during a wave", async () => {
    const a = await app();
    await send(
      a,
      [0, 1, 2, 3, 4].flatMap((client) => failures(10, client)),
    );
    // Repeats that came before the wave was seen do not count with them either.
    await send(a, [...throttled(200), ...unprotected(BURST - 1)]);
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    await send(a, unprotected(1));
    expect(await rulesOf(a)).toEqual(["credential-stuffing", "failed-signin-burst"]);
    // Without a wave both count together.
    const b = await app();
    await send(b, [...throttled(1 + 15), ...unprotected(BURST - 15)]);
    expect(await rulesOf(b)).toEqual(["failed-signin-burst"]);
  });

  it("forgets the repeats of a client when its wave opens the High Incident", async () => {
    const a = await app();
    // One client alone: 25 repeats, not yet a burst. Then four more join.
    await send(a, [...failures(10, 0), ...throttled(1 + 25, "enforce", 0)]);
    await send(
      a,
      [1, 2, 3, 4].flatMap((client) => failures(10, client)),
    );
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
    await send(a, unprotected(BURST - 1));
    expect(await rulesOf(a)).toEqual(["credential-stuffing"]);
  });
});
