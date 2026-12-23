import {
  EXAMPLE_SHIELD_EVENT,
  type Incident,
  IncidentDetailResponseSchema,
  ListIncidentsResponseSchema,
  ListPatchesResponseSchema,
  type ShieldEvent,
} from "@antireverse/protocol";
import { actorHash } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Queryable } from "../src/db/db.ts";
import { createDetector, type Detector } from "../src/detect/detector.ts";
import { JUDGED_AFTER_MS } from "../src/detect/sign-ups.ts";
import { FIXTURE_PATCH_CATALOG } from "./fixtures/patch-catalog.ts";
import {
  batchOf,
  bearer,
  createAppFor,
  createOrganization,
  json,
  makeTestApi,
  type TestApi,
  uuidv7,
  withReason,
} from "./helpers.ts";

// Slice 38, D-292: a request reads the Events it needs through an index and not the whole history of the App. Row-level
// security keeps PostgreSQL from using an index for a condition on a part of the payload, and only a plan made as the
// request role shows it. So every statement that requests and the Detector send here is explained first, as they send it.

const T0 = Date.parse("2026-12-23T12:00:00.000Z");
const ORDERS = "/api/orders/:id";

/**
 * What the condition on each index has to name, beyond the Organization, the App and the Environment, so that a scan of it
 * ends: a time that stands behind a column without a condition only filters.
 */
const BOUNDED: Readonly<Record<string, RegExp>> = {
  events_by_network: /\(ip_prefix = /,
  events_by_client: /\(ip_hash = /,
  events_replay: /\(ts [<>]/,
  events_recent: /\(received_at [<>]/,
  events_pkey: /\(event_id [=<>]/,
  events_sign_ups: /\(received_at [<>]/,
  events_copies: /\(received_at [<>]/,
  // These hold only a few of the Events: those that name a Virtual patch, and those with a Guard's word.
  events_by_patch: /^/,
  events_first_attested: /^/,
};

/** The ways of reading that PostgreSQL may take besides an index in its order, and the compiling of a query. */
const SETTINGS = "current_setting('enable_bitmapscan') || ' ' || current_setting('jit')";

interface Seen {
  sql: string;
  /** `SETTINGS` when it was sent. */
  settings: string;
  /** Each scan of `events` with its condition. */
  scans: string[];
  plan: string;
}

/** The scans of `events` in a plan, each with the lines that belong to it. */
function scansOf(plan: readonly string[]): string[] {
  const scans: string[] = [];
  for (const [n, line] of plan.entries()) {
    if (!/Scan.* (on events|using events_\w+|on events_\w+|using events_pkey|on events_pkey)/.test(line)) continue;
    // A bitmap's condition stands with the index that it is made from.
    if (/Bitmap Heap Scan/.test(line)) continue;
    const condition = plan.slice(n + 1).findIndex((next) => /->/.test(next));
    scans.push(
      [line, ...plan.slice(n + 1, condition < 0 ? undefined : n + 1 + condition)].map((l) => l.trim()).join(" "),
    );
  }
  return scans;
}

describe("Reads of Events", () => {
  let api: TestApi;
  const clock = { ms: T0 };
  const now = () => new Date(clock.ms);
  let detector: Detector;
  let stop: () => void;
  let admin: string;
  let appId: string;
  let key: string;
  let organizationId: string;
  const seen: Seen[] = [];

  beforeAll(async () => {
    const patches = FIXTURE_PATCH_CATALOG;
    api = await makeTestApi({ now, patches });
    detector = createDetector({ db: api.db, bus: api.bus, notifier: { incidentOpened: () => {} }, now, patches });
    stop = detector.start();
    const organization = await createOrganization(api, "Organization");
    admin = organization.admin_key.key;
    organizationId = organization.organization.id;
    const created = await createAppFor(api, admin, { name: "Storefront" });
    [appId, key] = [created.app.id, created.shield_key.key];
    // Others: a week of answers for sixty networks, so that PostgreSQL knows that one of them, or an hour, is a small part.
    for (let batch = 0; batch < 12; batch++) {
      clock.ms = T0 - (12 - batch) * 14 * 3_600_000;
      await ingest(Array.from({ length: 100 }, (_, n) => event({ network: 100 + (n % 60), status: 200 })));
    }
    clock.ms = T0;
    await api.db.owner((q) => q.query("ANALYZE events"));
    const tx = api.db.tx.bind(api.db);
    api.db.tx = (scope, fn) =>
      tx(scope, async (q) => {
        // The tables of a test are small enough to be read whole.
        await q.query("SELECT set_config('enable_seqscan', 'off', true)");
        return fn(explained(q));
      });
  });
  afterAll(async () => {
    stop();
    await detector.flush();
    await api.close();
  });

  const explained = (q: Queryable): Queryable => ({
    query: async (sql, params) => {
      if (/\b(FROM|JOIN) (events\b|"events")/.test(sql)) {
        const { rows } = await q.query<Record<string, string>>(`EXPLAIN ${sql}`, params);
        const lines = rows.map((row) => Object.values(row)[0] ?? "");
        const settings = (await q.query<{ now: string }>(`SELECT ${SETTINGS} AS now`)).rows[0]?.now ?? "";
        seen.push({ sql, settings, scans: scansOf(lines), plan: lines.join("\n") });
      }
      return q.query(sql, params);
    },
  });

  interface Answer {
    network?: number;
    host?: number;
    status?: number;
    route?: string;
    method?: ShieldEvent["request"]["method"];
    fresh?: boolean;
    patch?: string;
    /** A copy of a signed request: how many others with its signature were answered. */
    answered?: number;
  }
  const event = ({
    network = 0,
    host = 7,
    status = 403,
    route = ORDERS,
    method = "GET",
    fresh = true,
    patch,
    answered,
  }: Answer) => ({
    ...EXAMPLE_SHIELD_EVENT,
    event_id: uuidv7(clock.ms),
    ts: new Date(clock.ms - 1_000).toISOString(),
    request: { method, route, status, latency_ms: 1, ...(fresh ? { new_object: true } : {}) },
    decision: {
      ...EXAMPLE_SHIELD_EVENT.decision,
      limit_rule_id: null,
      ...(patch === undefined ? {} : { action: "block" as const, patch_id: patch, patch_body: "checked" as const }),
    },
    actor: {
      ip_prefix: `10.${network >> 8}.${network & 255}.0/24`,
      ip_hash: actorHash(key, `10.${network >> 8}.${network & 255}.${host}`),
    },
    ...(answered === undefined
      ? {}
      : { signature: { status: "replayed" as const, body: "checked" as const, copy: 2, others_answered: answered } }),
  });
  async function ingest(events: readonly ReturnType<typeof event>[]): Promise<void> {
    for (let from = 0; from < events.length; from += 100) {
      const res = await api.app.request("/v1/events", json(batchOf(events.slice(from, from + 100)), bearer(key)));
      expect(res.status).toBe(202);
    }
    await detector.flush();
  }
  const incidents = async (): Promise<Incident[]> => {
    const res = await api.app.request(`/v1/incidents?app_id=${appId}`, { headers: bearer(admin) });
    return ListIncidentsResponseSchema.parse(await res.json()).incidents;
  };
  const incidentOf = async (rule: string) => (await incidents()).find((incident) => incident.rule === rule) as Incident;
  const detailOf = async (rule: string) => {
    const res = await api.app.request(`/v1/incidents/${(await incidentOf(rule)).id}`, { headers: bearer(admin) });
    return IncidentDetailResponseSchema.parse(await res.json());
  };
  /** What was read of `events` by `act`: at least one statement, each scan of it bounded. */
  async function bounded(act: () => Promise<unknown>, statements = 1): Promise<void> {
    seen.length = 0;
    await act();
    expect(seen.length).toBeGreaterThanOrEqual(statements);
    for (const { sql, scans, plan } of seen) {
      expect(scans.length, `${sql}\n${plan}`).toBeGreaterThan(0);
      for (const scan of scans) {
        const condition = /Index Cond: .*?(?= Filter:|$)/.exec(scan)?.[0] ?? "";
        const index = /\bevents_\w+/.exec(scan)?.[0] ?? "";
        expect(BOUNDED[index]?.test(condition), `${sql}\n${plan}`).toBe(true);
        // Of a network or a client it reads the time it is asked about, and not all there is.
        const timed = /^events_by_(network|client)$/.test(index) && /\bts (BETWEEN|[<>])/.test(sql);
        if (timed) expect(condition, `${sql}\n${plan}`).toMatch(/\(ts [<>]/);
      }
    }
  }

  it("asks whether a client walks, by its hash and without one", async () => {
    await bounded(() => ingest(Array.from({ length: 40 }, () => event({}))));
    expect((await incidents()).map(({ rule }) => rule)).toEqual(["enumeration"]);
    const anonymous = Array.from({ length: 40 }, () => {
      const one = event({ network: 1 });
      return { ...one, actor: { ...one.actor, ip_hash: null } };
    });
    await bounded(() => ingest(anonymous));
    expect(await incidents()).toHaveLength(2);
  });

  it("shows an Incident, its evidence and its Actors", async () => {
    await bounded(async () => {
      const { evidence, actors } = await detailOf("enumeration");
      expect(evidence.length).toBeGreaterThan(0);
      expect(actors.length + evidence.length).toBeGreaterThan(0);
    }, 2);
    // A burst of failed sign-ins also asks which Policy versions its Events name.
    const guess = { status: 401, method: "POST", route: "/enter", network: 2, fresh: false } as const;
    await ingest(Array.from({ length: 30 }, () => event(guess)));
    await bounded(async () => expect((await detailOf("failed-signin-burst")).evidence).toHaveLength(20), 3);
  });

  it("shows an Incident about a route, whose evidence is of many networks", async () => {
    const login = { status: 401, method: "POST", route: "/login", fresh: false } as const;
    await bounded(() => ingest(Array.from({ length: 120 }, (_, n) => event({ ...login, network: 1_000 + n }))));
    const usual = (await api.db.tx({ organizationId }, (q) => q.query<{ now: string }>(`SELECT ${SETTINGS} AS now`)))
      .rows;
    await bounded(async () => expect((await detailOf("distributed-stuffing")).evidence).toHaveLength(20), 2);
    // PostgreSQL expects fewer than the twenty and would fetch and sort the whole span. It is kept to the index that gives
    // the newest first, for this one read.
    const [evidence, actors] = seen;
    expect(evidence?.plan).toMatch(/Index Scan using events_replay/);
    expect(evidence?.settings).toBe("off off");
    expect(actors?.sql).toMatch(/count\(\*\)/);
    expect(actors?.settings).toBe(usual[0]?.now);
  });

  it("asks who made accounts, what is usual, and who asked for nothing else; and shows both Incidents", async () => {
    const signUp = { status: 201, method: "POST", route: "/api/accounts", fresh: false } as const;
    const alone = Array.from({ length: 120 }, (_, n) => event({ ...signUp, network: 2_000 + n }));
    // The accounts of each network; then also what one usually makes, and the networks that did nothing else.
    for (const [list, after, questions] of [
      [alone, 0, 1],
      [Array.from({ length: 60 }, () => event({ ...signUp, network: 3_000 })), JUDGED_AFTER_MS, 3],
    ] as const) {
      clock.ms += after;
      await bounded(() => ingest(list), questions);
      for (const { scans } of seen) expect(scans.join("\n")).toMatch(/events_sign_ups/);
    }
    const both = (await incidents()).filter(({ rule }) => rule === "fake-accounts");
    expect(both.map(({ ip_prefix }) => ip_prefix).sort()).toEqual(["10.11.184.0/24", null]);
    for (const { id } of both) {
      await bounded(async () => {
        const res = await api.app.request(`/v1/incidents/${id}`, { headers: bearer(admin) });
        expect(IncidentDetailResponseSchema.parse(await res.json()).evidence).toHaveLength(20);
      }, 2);
    }
  });

  it("shows an Incident about copies of signed requests, whose evidence is of many networks", async () => {
    const copy = { status: 201, method: "POST", route: "/api/orders", fresh: false, answered: 2 } as const;
    await ingest(Array.from({ length: 30 }, (_, n) => event({ ...copy, network: 4_000 + (n % 3) })));
    await bounded(async () => {
      const { evidence, actors } = await detailOf("replayed-request");
      expect([evidence.length, actors.length]).toEqual([20, 3]);
    }, 2);
    for (const { scans } of seen) expect(scans.join("\n")).toMatch(/events_copies/);
  });

  it("shows an Incident about an exploit, and the hits of the Virtual patches", async () => {
    const hit = { patch: "vp_fixture_range_query", network: 3, fresh: false } as const;
    await ingest(Array.from({ length: 5 }, () => event(hit)));
    // PostgreSQL learns that few of the Events name a patch, as it does by itself on a server.
    await api.db.owner((q) => q.query("ANALYZE events"));
    await bounded(async () => expect((await detailOf("exploit-attempt")).evidence).toHaveLength(5), 2);
    await bounded(async () => {
      const res = await api.app.request(`/v1/apps/${appId}/patches?environment=development`, {
        headers: bearer(admin),
      });
      const { patches } = ListPatchesResponseSchema.parse(await res.json());
      expect(patches.find(({ id }) => id === hit.patch)?.hits_24h).toBe(5);
    });
  });

  it("switches safe mode on and off, which begins after the last Event received", async () => {
    for (const on of [true, false]) {
      await bounded(async () => {
        const res = await api.app.request(`/v1/apps/${appId}/environments/development/safe-mode`, {
          ...json({ on }, withReason(bearer(admin))),
          method: "PUT",
        });
        expect(res.status, await res.clone().text()).toBe(200);
      });
      // Not only since the period began, which may be a month ago.
      expect(seen[0]?.plan).toMatch(/\(received_at >= \('/);
      clock.ms += 60_000;
    }
  });

  it("blocks an Actor of an Incident, which it looks for in the evidence", async () => {
    const { id } = await incidentOf("failed-signin-burst");
    await bounded(async () => {
      const body = { target: { kind: "actor", ip_hash: actorHash(key, "10.0.2.7") }, ttl_s: 3_600 };
      const res = await api.app.request(`/v1/incidents/${id}/containments`, json(body, withReason(bearer(admin))));
      expect(res.status, await res.clone().text()).toBe(201);
    });
  });

  it("exports and erases a data subject", async () => {
    const subject = json({ ip_hash: actorHash(key, "10.0.110.7") }, withReason(bearer(admin)));
    await bounded(async () => {
      const res = await api.app.request("/v1/subjects/export", subject);
      expect(res.status).toBe(200);
      const lines = (await res.text()).trim().split("\n");
      expect(lines.length).toBeGreaterThan(20);
    }, 2);
    const erased = await api.app.request("/v1/subjects/erase", subject);
    expect(await erased.json()).toMatchObject({ report: { events_erased: 24 } });
    // A function's own statements are not seen here: it names the column.
    const { rows } = await api.db.owner((q) =>
      q.query<{ body: string }>("SELECT prosrc AS body FROM pg_proc WHERE proname = 'subject_erase'"),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.body.match(/ev\.ip_hash = p_ip_hash/g)).toHaveLength(2);
    expect(rows[0]?.body).not.toContain("'ip_hash'");
  });

  it("holds network and client of every Event in columns, whoever writes it, and takes nothing else for them", async () => {
    const { rows } = await api.db.owner((q) =>
      q.query<{ same: boolean; events: number }>(
        `SELECT (ip_prefix IS NOT DISTINCT FROM payload->'actor'->>'ip_prefix'
             AND ip_hash IS NOT DISTINCT FROM payload->'actor'->>'ip_hash') AS same, count(*)::int AS events
         FROM events WHERE organization_id = $1 GROUP BY 1`,
        [organizationId],
      ),
    );
    expect(rows).toEqual([{ same: true, events: 1_200 + 40 + 40 + 30 + 120 + 180 + 30 + 5 - 24 }]);
    await expect(
      api.db.tx({ organizationId }, (q) =>
        q.query(
          `INSERT INTO events (organization_id, event_id, app_id, environment, ts, type, ip_hash, payload)
           VALUES ($1, gen_random_uuid(), $2, 'production', now(), 'request.decision', 'iph_other', '{}')`,
          [organizationId, appId],
        ),
      ),
    ).rejects.toThrow(/ip_hash/);
  });
});
