import type { Environment } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { CRAWLER_NETWORKS } from "./crawlers.ts";
import { OBJECT_SQL } from "./rules.ts";

// `scraping` (slice 37, D-291): how many different objects a client got on a route within an hour, counted in memory
// without keeping an Event, and how many are far more than usual there, which only the Events in the database can tell.

/** A count is kept in slots of this long: an hour is over between 55 and 60 minutes. */
const SLOT_MS = 300_000;
const HOUR_MS = 3_600_000;

/** What a client got in one slot; `from` and `to` are the `ts` of the first and the last. */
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
  /** By time of arrival, the oldest first. */
  slots: (SpanRead & { slot: number })[];
  /** How many objects in an hour are worth a question. */
  needed: number;
  /** Nothing is asked before this time of arrival. */
  quietUntil: number;
}

/** Counts one object that arrived at `ms`, and forgets what is older than an hour. */
export function addRead(reader: Reader, ms: number, ts: number): void {
  const slot = Math.floor(ms / SLOT_MS);
  const last = reader.slots.at(-1);
  if (last !== undefined && last.slot >= slot) {
    last.count++;
    last.from = Math.min(last.from, ts);
    last.to = Math.max(last.to, ts);
    return;
  }
  reader.slots = reader.slots.filter((one) => one.slot > slot - HOUR_MS / SLOT_MS);
  reader.slots.push({ slot, count: 1, from: ts, to: ts });
}

/** What the client got in the hour that ends at `ms`. */
export function readWithinHour(reader: Reader, ms: number): SpanRead {
  const oldest = Math.floor(ms / SLOT_MS) - HOUR_MS / SLOT_MS;
  const span: SpanRead = { count: 0, from: Number.POSITIVE_INFINITY, to: Number.NEGATIVE_INFINITY };
  for (const { slot, count, from, to } of reader.slots) {
    if (slot <= oldest) continue;
    span.count += count;
    span.from = Math.min(span.from, from);
    span.to = Math.max(span.to, to);
  }
  return span;
}

/** So many times what is usual is far more. */
const FACTOR = 10;
/**
 * Clients to compare with at least. Of fewer nothing certain follows: next to four others, one of twenty honest visitors
 * of a map would be told of.
 */
const COMPARED_MIN = 20;
/** Objects that it takes in any case where there are fewer to compare with. */
const FEW_MIN = 1_000;
/**
 * The part of the clients that may get more than what is called usual, and of a few clients one: otherwise one address
 * that stays below the threshold would raise the measure for the next.
 */
const UNUSUAL = 0.05;
const unusual = (clients: number) => Math.max(1, Math.floor(clients * UNUSUAL));
/** The others are looked at this far back, … */
const USUAL_MS = 7 * 24 * HOUR_MS;
/** … and among this many of the App's newest Events: the cost has a bound, whatever the traffic. */
export const USUAL_EVENTS = 50_000;
/** One read of what is usual serves everybody who reaches the threshold in the App for this long. */
const SHARED_MS = 600_000;

/** Of a route the clients that got the most, each with its busiest hour, the greatest first; and how many there are. */
interface Clients {
  count: number;
  most: { client: string; got: number }[];
}

const clientOf = ({ ipHash, ipPrefix }: Reader) => ipHash ?? ipPrefix;

/** What the clients of the App's routes got between two times. */
async function readUsual(q: Queryable, reader: Reader, from: Date, to: Date, at: Date): Promise<Map<string, Clients>> {
  const { rows } = await q.query<{ route: string; client: string; got: number; clients: number }>(
    `WITH hours AS (
       SELECT ${OBJECT_SQL.route} AS route, payload->'actor'->>'ip_prefix' AS network,
         coalesce(payload->'actor'->>'ip_hash', payload->'actor'->>'ip_prefix') AS client, count(*)::int AS got
       FROM (
         SELECT environment, received_at, payload FROM events
         WHERE app_id = $1 AND received_at >= $3::timestamptz AND received_at < $4::timestamptz
         ORDER BY received_at DESC, event_id DESC
         LIMIT ${USUAL_EVENTS}
       ) AS recent
       WHERE environment = $2 AND payload->'actor'->>'ip_prefix' IS NOT NULL AND ${OBJECT_SQL.given}
       GROUP BY 1, 2, 3, date_trunc('hour', received_at)
     ), known AS (
       SELECT network FROM (SELECT DISTINCT network FROM hours) AS networks
       WHERE network = ANY($5::text[])
         OR EXISTS (SELECT 1 FROM detections WHERE app_id = $1 AND environment = $2 AND rule = 'scraping'
           AND ip_prefix = network AND detected_at >= $3::timestamptz AND detected_at <= $6::timestamptz)
         OR EXISTS (${ALLOWED_SQL("$1", "network")})
     ), ranked AS (
       SELECT route, client, max(got) AS got, count(*) OVER (PARTITION BY route)::int AS clients,
         row_number() OVER (PARTITION BY route ORDER BY max(got) DESC, client) AS place
       FROM hours WHERE network NOT IN (SELECT network FROM known)
       GROUP BY route, client
     )
     SELECT route, client, got, clients FROM ranked WHERE place <= greatest(1, floor(clients * ${UNUSUAL})) + 2
     ORDER BY route, place`,
    [reader.appId, reader.environment, from.toISOString(), to.toISOString(), [...CRAWLER_NETWORKS], at.toISOString()],
  );
  const usual = new Map<string, Clients>();
  for (const { route, client, got, clients } of rows) {
    const known = usual.get(route) ?? { count: clients, most: [] };
    known.most.push({ client, got });
    usual.set(route, known);
  }
  return usual;
}

/** A subquery with a row when an entry of the allowlist, for the App or the whole Organization, meets the network. */
const ALLOWED_SQL = (appId: string, network: string) =>
  `SELECT 1 FROM allowlist_entries WHERE (app_id IS NULL OR app_id = ${appId}) AND cidr::cidr && ${network}::cidr`;

/** How many other clients there are, and what 95 % of them stay under (0 when that cannot be said). */
function usualOf(clients: Clients | undefined, own: string): { others: number; got: number } {
  if (clients === undefined) return { others: 0, got: 0 };
  const most = clients.most.filter(({ client }) => client !== own);
  const others = clients.count - (clients.most.length - most.length);
  return { others, got: most[unusual(others)]?.got ?? 0 };
}

export type ReadingCheck = (q: Queryable, reader: Reader, at: Date) => Promise<number | null>;

/**
 * How many objects of its route the client has to get in an hour to be told of, or null when it may read all it likes:
 * a network that the customer's allowlist meets. The caller applies the rule's own threshold.
 *
 * Compared with Events older than an hour: those who read side by side do not hide each other, and an attack does not
 * become what is usual while it runs. Networks told of before are left out for the same reason. Only where few came
 * before, the others of the last hour are taken, if they are enough. Runs in a transaction of the App's Organization;
 * what is usual is read once for all clients and routes of the App within `SHARED_MS`.
 */
export function createReadingCheck(): ReadingCheck {
  /** By App, Environment and span; the oldest first. */
  const shared = new Map<string, { at: number; usual: Promise<Map<string, Clients>> }>();

  function usualAt(q: Queryable, reader: Reader, at: Date, span: "before" | "now"): Promise<Map<string, Clients>> {
    const key = JSON.stringify([reader.appId, reader.environment, span]);
    const ms = at.getTime();
    const known = shared.get(key);
    if (known !== undefined && Math.abs(ms - known.at) < SHARED_MS) return known.usual;
    for (const [other, { at: then }] of shared) if (ms - then >= SHARED_MS) shared.delete(other);
    const hourAgo = ms - HOUR_MS;
    const [from, to] = span === "before" ? [ms - USUAL_MS, hourAgo] : [hourAgo, ms + 1];
    const entry = { at: ms, usual: readUsual(q, reader, new Date(from), new Date(to), at) };
    shared.delete(key);
    shared.set(key, entry);
    // Whoever waits for it hears of the failure; the next one asks again.
    entry.usual.catch(() => {
      if (shared.get(key) === entry) shared.delete(key);
    });
    return entry.usual;
  }

  return async (q, reader, at) => {
    const { rows } = await q.query(`${ALLOWED_SQL("$1", "$2")} LIMIT 1`, [reader.appId, reader.ipPrefix]);
    if (rows.length > 0) return null;
    const own = clientOf(reader);
    const before = usualOf((await usualAt(q, reader, at, "before")).get(reader.route), own);
    if (before.others >= COMPARED_MIN) return before.got * FACTOR;
    const now = usualOf((await usualAt(q, reader, at, "now")).get(reader.route), own);
    if (now.others >= COMPARED_MIN) return now.got * FACTOR;
    // Not by the few of now: they may read side by side.
    return Math.max(FEW_MIN, before.got * FACTOR);
  };
}
