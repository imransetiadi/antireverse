import type { Environment } from "@antireverse/protocol";
import type { Db, Queryable } from "../db/db.ts";

// `scraping` (slice 37, D-291): how many different objects a client got on a route within an hour, counted in memory
// without keeping an Event, and how many are far more than usual there: for that a table keeps what each network got.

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
  /** The client. */
  ipHash: string;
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
    // Everything in it was got again later.
    if (count === 0) continue;
    read.count += count;
    read.from = Math.min(read.from, from);
    read.to = Math.max(read.to, to);
  }
  return read;
}

/** So many times what others got is far more. */
export const FACTOR = 10;
/**
 * What others got is what this many networks got at least, or on a large route this part of them: fewer could raise the
 * measure for the next, or are readers as unusual as the one in question.
 */
const OTHERS = 5;
const OTHERS_PART = 0.05;
/** Networks to compare with at least. Of fewer nothing certain follows. */
export const NETWORKS_MIN = 100;
/** Objects that it takes in any case where there are fewer: somebody who watches a film may be the first. */
const FEW_MIN = 3_000;
/** The others are looked at this far back, and kept no longer, … */
const USUAL_MS = 7 * 24 * HOUR_MS;
/** … and among this many of the newest rows of the route: the cost has a bound, however many networks come. */
export const USUAL_ROWS = 50_000;
/** One read of what is usual serves everybody who asks about the route for this long. */
export const SHARED_MS = 600_000;
/** What networks got is written this often for an Organization, or as soon as there are so many rows of it. */
const NOTE_MS = 60_000;
const NOTE_ROWS = 5_000;
/** So many networks that were not told of in the last day are told of for one route within an hour. */
const TOLD_NETWORKS = 10;
const TOLD_MS = 24 * HOUR_MS;

/** Writes rows of `route_reads`, in the order of their key: two processes that write the same ones wait in line. */
export const NOTE_SQL = `INSERT INTO route_reads AS r
    (organization_id, app_id, environment, route, hour, ip_prefix, objects)
  SELECT $1::text, app_id, environment, route, hour, ip_prefix, objects
  FROM jsonb_to_recordset($2::jsonb)
    AS n(app_id text, environment text, route text, hour timestamptz, ip_prefix text, objects int)
  ORDER BY app_id, environment, route, hour, ip_prefix
  ON CONFLICT (organization_id, app_id, environment, route, hour, ip_prefix)
    DO UPDATE SET objects = EXCLUDED.objects WHERE r.objects < EXCLUDED.objects`;

/**
 * The key gives the newest rows first, and the read ends with the last that it needs. Any other way fetches the whole
 * week and sorts it, which PostgreSQL prefers when it expects few.
 */
export const PLAN_SQL =
  "SELECT set_config('enable_bitmapscan', 'off', true), set_config('enable_seqscan', 'off', true)";

/** Of the table expression `networks`, one row with the number `got` for each: how many they are, and what the fifth got. */
export const FIFTH_SQL = `SELECT (SELECT count(*) FROM networks)::int AS networks,
    coalesce((SELECT got FROM networks ORDER BY got DESC LIMIT 1
      OFFSET (SELECT greatest(${OTHERS}, ceil(count(*) * ${OTHERS_PART})) - 1 FROM networks)), 0)::int AS got`;

/**
 * How many networks got something on a route between two times, and what the fifth of them got (the one at 5 % from the
 * top where there are more than a hundred): each stands for its busiest client in its busiest hour. Those told of
 * are not left out: so a route where some read much goes quiet by itself, once five networks did or 5 %. Parameters: App,
 * Environment, route, from, to.
 */
export const USUAL_SQL = `WITH recent AS (
    SELECT ip_prefix, objects FROM route_reads
    WHERE app_id = $1 AND environment = $2 AND route = $3 AND hour >= $4::timestamptz AND hour < $5::timestamptz
    ORDER BY hour DESC
    LIMIT ${USUAL_ROWS}
  ), networks AS (
    SELECT max(objects) AS got FROM recent GROUP BY ip_prefix
  )
  ${FIFTH_SQL}`;

export interface Usual {
  networks: number;
  /** What the fifth of them got in an hour. */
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

/**
 * Whether ten networks were told of for the route for the first time in a day within the last hour, and this one was not:
 * after a release that gets more for everybody it takes hours until that is known to be usual. Those that go on are not
 * counted, or ten that repeat themselves would hide everybody else.
 */
export async function enoughToldOf(
  q: Queryable,
  { appId, environment, ipPrefix, route }: Pick<Reader, "appId" | "environment" | "ipPrefix" | "route">,
  at: Date,
): Promise<boolean> {
  const { rows } = await q.query<{ networks: number; own: boolean }>(
    `SELECT count(*) FILTER (WHERE first > $6::timestamptz)::int AS networks,
       coalesce(bool_or(ip_prefix = $3), false) AS own
     FROM (
       SELECT ip_prefix, min(detected_at) AS first FROM detections
       WHERE app_id = $1 AND environment = $2 AND rule = 'scraping' AND route = $4 AND detected_at > $5::timestamptz
       GROUP BY ip_prefix
     ) AS told`,
    [
      appId,
      environment,
      ipPrefix,
      route,
      new Date(at.getTime() - TOLD_MS).toISOString(),
      new Date(at.getTime() - HOUR_MS).toISOString(),
    ],
  );
  const { networks = 0, own = false } = rows[0] ?? {};
  return networks >= TOLD_NETWORKS && !own;
}

/** Removes at most `batch` rows that are too old, as the owner of the database: how many of each Organization. */
export async function sweepRouteReads(q: Queryable, at: Date, batch: number): Promise<Record<string, number>> {
  const { rows } = await q.query<{ organization_id: string; removed: number }>(
    `WITH gone AS (
       DELETE FROM route_reads
       WHERE ctid = ANY (ARRAY(SELECT ctid FROM route_reads WHERE hour AT TIME ZONE 'UTC' < $1::timestamptz AT TIME ZONE 'UTC' LIMIT $2::int))
       RETURNING organization_id
     ) SELECT organization_id, count(*)::int AS removed FROM gone GROUP BY organization_id`,
    [new Date(at.getTime() - USUAL_MS).toISOString(), batch],
  );
  return Object.fromEntries(rows.map(({ organization_id, removed }) => [organization_id, removed]));
}

interface Note {
  app_id: string;
  environment: Environment;
  route: string;
  hour: string;
  ip_prefix: string;
  objects: number;
}

/** What the networks of a route usually get. */
export interface UsualReads {
  /**
   * Notes how many different objects a client got within the hour that ends now. The answer is there when this wrote what
   * was noted, and resolves once it is written.
   */
  note(organizationId: string, reader: Omit<Reader, "ipHash">, count: number, at: Date): Promise<void> | undefined;
  /** How many of them a client has to get within an hour to be told of. */
  needed(organizationId: string, reader: Pick<Reader, "appId" | "environment" | "route">, at: Date): Promise<number>;
  forget(organizationId: string): void;
  /** Writes everything that is noted. */
  end(): Promise<void>[];
}

/**
 * `route_reads` holds one number for a network, route and hour: the most that one client of the network had got within an
 * hour. So it does not matter how often anybody asks: one address cannot push the others out of what is compared. It is
 * written with the first object that comes a minute later. A write that fails loses those numbers: a network that goes on
 * is noted again.
 *
 * Compared with the hours of the clock before the last full one, one to two hours ago: those who read side by side do
 * not hide each other, and an attack does not become what is usual while it runs. What is usual is read once for all
 * clients of a route within `SHARED_MS`, in a transaction of its own: those who wait for it hold no connection.
 */
export function createUsualReads(db: Pick<Db, "tx">): UsualReads {
  /** By Organization: what is not written yet, by its key, and since when. */
  const noted = new Map<string, { since: number; notes: Map<string, Note> }>();
  /** By Organization: what is being written. */
  const writing = new Map<string, Promise<void>>();
  /** By App, Environment and route; the oldest first. */
  const shared = new Map<string, { at: number; usual: Promise<Usual> }>();

  async function write(organizationId: string): Promise<void> {
    const notes = noted.get(organizationId)?.notes ?? new Map<string, Note>();
    noted.delete(organizationId);
    const written = db.tx({ organizationId }, async (q) => {
      await q.query(NOTE_SQL, [organizationId, JSON.stringify([...notes.values()])]);
    });
    // Whoever asks meanwhile waits for it, and hears of no failure of it.
    const over = written.catch(() => {});
    writing.set(organizationId, over);
    try {
      await written;
    } finally {
      if (writing.get(organizationId) === over) writing.delete(organizationId);
    }
  }

  async function readUsual(organizationId: string, params: readonly string[]): Promise<Usual> {
    await writing.get(organizationId);
    return db.tx({ organizationId }, async (q) => {
      await q.query(PLAN_SQL);
      const { rows } = await q.query<Usual>(USUAL_SQL, [...params]);
      return rows[0] as Usual;
    });
  }

  return {
    note(organizationId, { appId, environment, route, ipPrefix }, count, at) {
      const ms = at.getTime();
      const own = noted.get(organizationId);
      const full = own !== undefined && (Math.abs(ms - own.since) >= NOTE_MS || own.notes.size >= NOTE_ROWS);
      const written = full ? write(organizationId) : undefined;
      const { notes } = noted.get(organizationId) ?? { notes: new Map<string, Note>() };
      if (notes.size === 0) noted.set(organizationId, { since: ms, notes });
      const hour = Math.floor(ms / HOUR_MS) * HOUR_MS;
      const key = JSON.stringify([appId, environment, route, hour, ipPrefix]);
      const known = notes.get(key);
      if (known !== undefined) known.objects = Math.max(known.objects, count);
      else
        notes.set(key, {
          app_id: appId,
          environment,
          route,
          hour: new Date(hour).toISOString(),
          ip_prefix: ipPrefix,
          objects: count,
        });
      return written;
    },

    async needed(organizationId, { appId, environment, route }, at) {
      const ms = at.getTime();
      const key = JSON.stringify([appId, environment, route]);
      let known = shared.get(key);
      if (known === undefined || Math.abs(ms - known.at) >= SHARED_MS) {
        for (const [other, { at: then }] of shared) if (ms - then >= SHARED_MS) shared.delete(other);
        const to = (Math.floor(ms / HOUR_MS) - 1) * HOUR_MS;
        const params = [appId, environment, route, new Date(to - USUAL_MS).toISOString(), new Date(to).toISOString()];
        const entry = { at: ms, usual: readUsual(organizationId, params) };
        shared.set(key, entry);
        // Whoever waits for it hears of the failure; the next one asks again.
        entry.usual.catch(() => {
          if (shared.get(key) === entry) shared.delete(key);
        });
        known = entry;
      }
      const { networks, got } = await known.usual;
      return Math.min(READ_MAX, Math.max(networks < NETWORKS_MIN ? FEW_MIN : 0, got * FACTOR));
    },

    forget: (organizationId) => void noted.delete(organizationId),
    end: () => [...noted.keys()].map(write),
  };
}
