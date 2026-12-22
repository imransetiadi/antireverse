import type { Environment } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { OBJECT_SQL } from "./rules.ts";

// `enumeration` (slice 34, D-288): what the Detector cannot know from the refused objects it counted in memory. What
// the client got on the same route, and whether the route refuses everybody.

/** The objects of a client are compared over this long, or longer when it took longer to count them, … */
const OWN_MS = 300_000;
/** … and among this many of its newest Events. */
const OWN_EVENTS = 20_000;
/** The others are looked at this far back, … */
const OTHERS_MS = 3_600_000;
/** … and among this many of the App's newest Events: the cost has a bound, whatever the traffic. */
export const OTHERS_EVENTS = 50_000;
/**
 * A route is broken, or has moved, when it refuses at least this many other networks, and at least half of those that
 * asked for an object there. Fewer say nothing: an attacker has a second address, and a third.
 */
const BROKEN_NETWORKS_MIN = 10;
/** On such a route one Incident in this time tells of all who meet it. */
const BROKEN_TOLD_MS = 3_600_000;
/** One read of how the networks fared serves everybody who reaches the threshold in the App for this long. */
export const SHARED_MS = 10_000;

export interface Walker {
  appId: string;
  environment: Environment;
  ipPrefix: string;
  /** The client, or null when Shield has no actor key: then all clients of the network without a hash. */
  ipHash: string | null;
  /** The route as `walkedRoute` gives it. */
  route: string;
}

/** By route and network, whether most of the objects that were new to the network there were refused. */
type Fared = Map<string, Map<string, boolean>>;

async function howNetworksFared(q: Queryable, { appId, environment }: Walker, at: Date): Promise<Fared> {
  const { rows } = await q.query<{ route: string; network: string; refused: boolean }>(
    `SELECT ${OBJECT_SQL.route} AS route, payload->'actor'->>'ip_prefix' AS network,
       count(*) FILTER (WHERE ${OBJECT_SQL.refused}) > count(*) FILTER (WHERE ${OBJECT_SQL.served}) AS refused
     FROM (
       SELECT environment, payload FROM events
       WHERE app_id = $1 AND received_at BETWEEN $3::timestamptz AND $4::timestamptz
       ORDER BY received_at DESC, event_id DESC
       LIMIT ${OTHERS_EVENTS}
     ) AS recent
     WHERE environment = $2 AND payload->'actor'->>'ip_prefix' IS NOT NULL
       AND (${OBJECT_SQL.refused} OR ${OBJECT_SQL.served})
     GROUP BY 1, 2`,
    [appId, environment, new Date(at.getTime() - OTHERS_MS).toISOString(), at.toISOString()],
  );
  const fared: Fared = new Map();
  for (const { route, network, refused } of rows) {
    const networks = fared.get(route) ?? new Map<string, boolean>();
    networks.set(network, refused);
    fared.set(route, networks);
  }
  return fared;
}

/** Whether at least half of the objects that were new to the client on the route were refused. */
async function mostlyRefused(q: Queryable, walker: Walker, from: Date, to: Date): Promise<boolean> {
  const { appId, environment, ipPrefix, ipHash, route } = walker;
  const since = new Date(Math.min(from.getTime(), to.getTime() - OWN_MS));
  // An actor hash stands for one address. By the hash alone, so that PostgreSQL reads the client's Events
  // (`events_by_actor_hash`) and not those of its whole network, for each of its clients.
  const client =
    ipHash === null
      ? "payload->'actor'->>'ip_prefix' = $3 AND payload->'actor'->>'ip_hash' IS NULL"
      : "payload->'actor'->>'ip_hash' = $3";
  const { rows } = await q.query<{ refused: number; served: number }>(
    `SELECT count(*) FILTER (WHERE ${OBJECT_SQL.refused})::int AS refused,
       count(*) FILTER (WHERE ${OBJECT_SQL.served})::int AS served
     FROM (
       SELECT payload FROM events
       WHERE app_id = $1 AND environment = $2 AND ${client} AND ts BETWEEN $4::timestamptz AND $5::timestamptz
       ORDER BY ts DESC
       LIMIT ${OWN_EVENTS}
     ) AS own
     WHERE ${OBJECT_SQL.route} = $6`,
    [appId, environment, ipHash ?? ipPrefix, since.toISOString(), to.toISOString(), route],
  );
  const { refused = 0, served = 0 } = rows[0] ?? {};
  return refused > 0 && refused >= served;
}

/** Whether a Detection since `since` tells of a walk of another network on the route. */
async function toldOfAnother(q: Queryable, walker: Walker, since: Date): Promise<boolean> {
  const { appId, environment, ipPrefix, route } = walker;
  const { rows } = await q.query<{ others: boolean; own: boolean }>(
    `SELECT coalesce(bool_or(ip_prefix <> $3), false) AS others, coalesce(bool_or(ip_prefix = $3), false) AS own
     FROM detections
     WHERE app_id = $1 AND environment = $2 AND rule = 'enumeration' AND route = $4 AND detected_at > $5::timestamptz`,
    [appId, environment, ipPrefix, route, since.toISOString()],
  );
  // The one that is told of goes on with its own Incident.
  return rows[0]?.others === true && rows[0].own === false;
}

export type WalkCheck = (q: Queryable, walker: Walker, from: Date, to: Date, at: Date) => Promise<boolean>;

/**
 * Whether the refused objects of a client are a walk to tell of: at least half of the objects that were new to it on the
 * route were refused. `from` and `to` are the `ts` of the first and the last one counted, `at` the time of receipt of
 * the last. An object that it asks for again, and an answer that neither gives nor refuses one, count for nothing:
 * otherwise a client could hide a walk behind its own order.
 *
 * Where the route refuses most other networks too, one Incident an hour stands for all of them. It never falls silent:
 * those who walk side by side would hide each other.
 *
 * How the networks fared is read once for all clients and routes of the App within `SHARED_MS`: the read costs the same
 * whoever asks, and many addresses that walk together would keep the database busy with it. Runs in a transaction of
 * the App's Organization.
 */
export function createWalkCheck(): WalkCheck {
  /** By App and Environment; the oldest first. It holds no more networks than Events were read. */
  const shared = new Map<string, { at: number; fared: Promise<Fared> }>();

  function faredAt(q: Queryable, walker: Walker, at: Date): Promise<Fared> {
    const key = JSON.stringify([walker.appId, walker.environment]);
    const ms = at.getTime();
    const known = shared.get(key);
    // Batches may arrive in another order than the API received them.
    if (known !== undefined && Math.abs(ms - known.at) < SHARED_MS) return known.fared;
    for (const [other, { at: then }] of shared) if (ms - then >= SHARED_MS) shared.delete(other);
    const entry = { at: ms, fared: howNetworksFared(q, walker, at) };
    shared.delete(key);
    shared.set(key, entry);
    // Whoever waits for it hears of the failure; the next one asks again.
    entry.fared.catch(() => {
      if (shared.get(key) === entry) shared.delete(key);
    });
    return entry.fared;
  }

  return async (q, walker, from, to, at) => {
    if (!(await mostlyRefused(q, walker, from, to))) return false;
    const networks = (await faredAt(q, walker, at)).get(walker.route) ?? new Map<string, boolean>();
    const others = [...networks].filter(([network]) => network !== walker.ipPrefix);
    const refused = others.filter(([, mostly]) => mostly).length;
    if (refused < BROKEN_NETWORKS_MIN || refused * 2 < others.length) return true;
    return !(await toldOfAnother(q, walker, new Date(at.getTime() - BROKEN_TOLD_MS)));
  };
}

/**
 * Whether a Detection of the last `withinMs` already tells of a walk of this network on this route, in an Incident that
 * is not resolved.
 */
export async function walkIsTold(
  q: Queryable,
  { appId, environment, ipPrefix, route }: Walker,
  at: Date,
  withinMs: number,
): Promise<boolean> {
  const { rows } = await q.query(
    `SELECT 1 FROM detections AS d JOIN incidents AS i ON i.id = d.incident_id
     WHERE d.app_id = $1 AND d.environment = $2 AND d.rule = 'enumeration' AND d.ip_prefix = $3 AND d.route = $4
       AND d.detected_at > $5::timestamptz AND i.status <> 'resolved'
     LIMIT 1`,
    [appId, environment, ipPrefix, route, new Date(at.getTime() - withinMs).toISOString()],
  );
  return rows.length > 0;
}
