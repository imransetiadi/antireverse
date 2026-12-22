import type { Environment } from "@antireverse/protocol";
import type { Db, Queryable } from "../db/db.ts";

// `scraping` (slice 37, D-291): how many different objects a client got on a route within an hour, counted in memory
// without keeping an Event, and how many are far more than usual there, which only the Events in the database can tell.

/** A count is kept in slots of this long: an hour is over between 55 and 60 minutes. */
const SLOT_MS = 300_000;
const HOUR_MS = 3_600_000;
const SLOTS = HOUR_MS / SLOT_MS;
/** So many different objects within an hour are too many everywhere. No more are remembered of a client. */
export const READ_MAX = 10_000;

/** What a client got within an hour; `from` and `to` are the `ts` of the first and the last. */
export interface SpanRead {
  count: number;
  from: number;
  to: number;
}

export interface Reader {
  appId: string;
  environment: Environment;
  ipPrefix: string;
  /** The client, or null when Shield has no actor key: then all clients of the network without a hash. */
  ipHash: string | null;
  /** The route as `walkedRoute` gives it. */
  route: string;
  /** The slot in which the client last got each object, by the object's tag. */
  objects: Map<number, number>;
  /** Of each slot, how many objects were last got in it. */
  slots: Map<number, SpanRead>;
  /** The newest slot. */
  newest: number;
  /** When it last got one, by time of arrival. */
  seenAt: number;
  /** How many objects in an hour are worth a question, … */
  needed: number;
  /** … which is believed until this time of arrival. */
  neededUntil: number;
  /** Nothing is asked before this time of arrival. */
  quietUntil: number;
}

/** Forgets what the client got. */
export function forgetReads(reader: Reader): void {
  reader.objects.clear();
  reader.slots.clear();
}

/** Counts an object that the client got at `ts`, once within the hour that ends with the newest. */
export function addRead(reader: Reader, ts: number, tag: number): void {
  const slot = Math.floor(ts / SLOT_MS);
  if (slot > reader.newest) {
    reader.newest = slot;
    for (const old of reader.slots.keys()) if (old <= slot - SLOTS) reader.slots.delete(old);
    for (const [object, last] of reader.objects) if (last <= slot - SLOTS) reader.objects.delete(object);
  }
  if (slot <= reader.newest - SLOTS) return;
  const last = reader.objects.get(tag);
  if (last === undefined && reader.objects.size >= READ_MAX) return;
  const span = reader.slots.get(slot) ?? { count: 0, from: ts, to: ts };
  span.from = Math.min(span.from, ts);
  span.to = Math.max(span.to, ts);
  reader.slots.set(slot, span);
  if (last !== undefined) {
    if (last >= slot) return;
    (reader.slots.get(last) as SpanRead).count--;
  }
  span.count++;
  reader.objects.set(tag, slot);
}

/** What the client got in the hour that ends with the newest. */
export function readWithinHour(reader: Reader): SpanRead {
  const read: SpanRead = { count: 0, from: Number.POSITIVE_INFINITY, to: Number.NEGATIVE_INFINITY };
  for (const { count, from, to } of reader.slots.values()) {
    read.count += count;
    read.from = Math.min(read.from, from);
    read.to = Math.max(read.to, to);
  }
  return read;
}

/** So many times what half of the networks stay under is far more than usual. */
const FACTOR = 100;
/** Networks to compare with at least. Of fewer nothing certain follows. */
const NETWORKS_MIN = 20;
/** Objects that it takes in any case where there are fewer: somebody who watches a film may be the first. */
const FEW_MIN = 3_000;
/** The others are looked at this far back, … */
const USUAL_MS = 7 * 24 * HOUR_MS;
/** … and among this many of the newest Events of the route: the cost has a bound, whatever the traffic. */
const USUAL_EVENTS = 50_000;
/** One read of what is usual serves everybody who asks about the route for this long. */
export const SHARED_MS = 600_000;

/**
 * How many networks got something on a route between two times, and what half of them stay under: each stands for its
 * busiest client in its busiest hour. Nobody is left out, neither those told of nor crawlers: whoever wants to raise the
 * measure needs half of the networks, and a route where everybody reads much is one. Where the newest Events are less
 * than an hour, a client got as much more in the hour as that is longer. Parameters: App, Environment, route, from, to.
 */
export const USUAL_SQL = `WITH recent AS (
    SELECT received_at, payload->'actor'->>'ip_prefix' AS network,
      coalesce(payload->'actor'->>'ip_hash', payload->'actor'->>'ip_prefix') AS client,
      payload->'request'->>'object_tag' AS object
    FROM events
    WHERE app_id = $1 AND environment = $2 AND given_route = $3
      AND received_at >= $4::timestamptz AND received_at < $5::timestamptz
    ORDER BY received_at DESC
    LIMIT ${USUAL_EVENTS}
  ), hours AS (
    SELECT network, count(DISTINCT object) AS got FROM recent WHERE network IS NOT NULL
    GROUP BY network, client, floor(extract(epoch FROM $5::timestamptz - received_at) / 3600)
  ), networks AS (
    SELECT max(got) AS got FROM hours GROUP BY network
  )
  SELECT count(*)::int AS networks, coalesce(percentile_disc(0.5) WITHIN GROUP (ORDER BY got), 0)::int AS got,
    (SELECT CASE WHEN count(*) < ${USUAL_EVENTS} THEN 3600
       ELSE extract(epoch FROM max(received_at) - min(received_at)) END FROM recent)::float8 AS seconds
  FROM networks`;

interface Usual {
  networks: number;
  /** What half of them stay under in an hour. */
  got: number;
}

/** Whether an entry of the never block list, for the App or the whole Organization, meets the network. */
export async function mayReadAll(q: Queryable, appId: string, ipPrefix: string): Promise<boolean> {
  const { rows } = await q.query(
    "SELECT 1 FROM allowlist_entries WHERE (app_id IS NULL OR app_id = $1) AND cidr::cidr && $2::cidr LIMIT 1",
    [appId, ipPrefix],
  );
  return rows.length > 0;
}

/** How many different objects of its route a client has to get within an hour to be told of. */
export type ReadingCheck = (
  organizationId: string,
  reader: Pick<Reader, "appId" | "environment" | "route">,
  at: Date,
) => Promise<number>;

/**
 * Compared with Events older than an hour: those who read side by side do not hide each other, and an attack does not
 * become what is usual while it runs. Only where few networks came before, all until now are taken, if they are enough.
 * What is usual is read once for all clients of a route within `SHARED_MS`, in a transaction of its own: those who wait
 * for it hold no connection.
 */
export function createReadingCheck(db: Pick<Db, "tx">): ReadingCheck {
  /** By App, Environment, route and span; the oldest first. */
  const shared = new Map<string, { at: number; usual: Promise<Usual> }>();

  async function readUsual(organizationId: string, params: readonly string[]): Promise<Usual> {
    return db.tx({ organizationId }, async (q) => {
      const { rows } = await q.query<Usual & { seconds: number }>(USUAL_SQL, [...params]);
      const { networks, got, seconds } = rows[0] as Usual & { seconds: number };
      return { networks, got: got * Math.max(1, HOUR_MS / 1_000 / Math.max(1, seconds)) };
    });
  }

  return async (organizationId, { appId, environment, route }, at) => {
    const ms = at.getTime();
    function usualAt(span: "before" | "now"): Promise<Usual> {
      const key = JSON.stringify([appId, environment, route, span]);
      const known = shared.get(key);
      if (known !== undefined && Math.abs(ms - known.at) < SHARED_MS) return known.usual;
      for (const [other, { at: then }] of shared) if (ms - then >= SHARED_MS) shared.delete(other);
      const to = span === "before" ? ms - HOUR_MS : ms + 1;
      const params = [appId, environment, route, new Date(ms - USUAL_MS).toISOString(), new Date(to).toISOString()];
      const entry = { at: ms, usual: readUsual(organizationId, params) };
      shared.delete(key);
      shared.set(key, entry);
      // Whoever waits for it hears of the failure; the next one asks again.
      entry.usual.catch(() => {
        if (shared.get(key) === entry) shared.delete(key);
      });
      return entry.usual;
    }
    const wanted = (usual: Usual, least: number) => Math.min(READ_MAX, Math.max(least, Math.ceil(usual.got * FACTOR)));

    const before = await usualAt("before");
    if (before.networks >= NETWORKS_MIN) return wanted(before, 0);
    const now = await usualAt("now");
    if (now.networks >= NETWORKS_MIN) return wanted(now, 0);
    // Not by the few of now: they may read side by side, and the one who asks is among them.
    return wanted(before, FEW_MIN);
  };
}
