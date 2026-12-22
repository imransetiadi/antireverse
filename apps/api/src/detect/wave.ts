import type { Environment } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { signInSql } from "./rules.ts";

// `distributed-stuffing` (slice 33b, D-284): what the Detector cannot know from the refused sign-ins it counted in
// memory. How many sign-ins of the route succeeded meanwhile, and how many networks are refused there at other hours.
// Both are read from the stored Events, so a restart forgets neither.

/** The earlier spans that say what is usual, in hours before now. */
const EARLIER_HOURS = [1, 2, 3, 6, 12, 24] as const;
/** The shortest span looked at: Shield sends its Events in batches, and a batch arrives in one instant. */
export const WAVE_SPAN_MIN_MS = 60_000;
/** After a look at a route, whatever it said, none for this long. */
export const WAVE_QUIET_MS = 60_000;
/** An attack: at least this share of the route's sign-ins is refused, … */
const REFUSED_SHARE = 0.5;
/** … and at least this many times the networks that are usual. */
const TIMES_USUAL = 3;

export interface Wave {
  /** Refused sign-ins, and the different networks they came from. */
  refused: number;
  networks: number;
  /** `ts` of the first and the last of them. */
  from: Date;
  to: Date;
}

/** The middle one, or the mean of the middle two; 0 of none. */
function median(numbers: readonly number[]): number {
  const sorted = [...numbers].sort((a, b) => a - b);
  const half = sorted.length / 2;
  const [low = 0, high = 0] = [sorted[Math.ceil(half) - 1], sorted[Math.floor(half)]];
  return (low + high) / 2;
}

/**
 * The refused sign-ins of a route received in the `spanMs` up to `at`, when they are an attack; null when they are not: most
 * sign-ins succeed, or as many networks are refused at other hours. An hour in which nobody used the route says
 * nothing. Nor does one that an Incident of this route covers: an attack of days would become usual, and its Incident
 * would stop while it goes on. Runs in a transaction of the App's Organization.
 */
export async function findWave(
  q: Queryable,
  { appId, environment, route }: { appId: string; environment: Environment; route: string },
  at: Date,
  spanMs: number,
): Promise<Wave | null> {
  const { answered, refused } = signInSql("$3");
  const { rows } = await q.query<{
    hours: number;
    answered: number;
    refused: number;
    networks: number;
    from: Date | null;
    to: Date | null;
  }>(
    `WITH spans AS (
       SELECT hours, until, until - $5::int * interval '1 millisecond' AS since
       FROM (SELECT hours, $4::timestamptz - hours * interval '1 hour' AS until FROM unnest($6::int[]) AS hours) AS s
     )
     SELECT spans.hours, seen.* FROM spans CROSS JOIN LATERAL (
       SELECT count(*)::int AS answered,
         count(*) FILTER (WHERE ${refused})::int AS refused,
         count(DISTINCT payload->'actor'->>'ip_prefix') FILTER (WHERE ${refused})::int AS networks,
         min(ts) FILTER (WHERE ${refused}) AS "from",
         max(ts) FILTER (WHERE ${refused}) AS "to"
       FROM events
       WHERE app_id = $1 AND environment = $2 AND received_at BETWEEN spans.since AND spans.until
         AND ${answered}
     ) AS seen
     WHERE spans.hours = 0 OR NOT EXISTS (
       SELECT 1 FROM incidents
       WHERE app_id = $1 AND environment = $2 AND rule = 'distributed-stuffing' AND route = $3
         AND first_seen <= spans.until AND last_seen >= spans.since)`,
    [appId, environment, route, at.toISOString(), spanMs, [0, ...EARLIER_HOURS]],
  );
  const current = rows.find((row) => row.hours === 0);
  if (current === undefined || current.from === null || current.to === null) return null;
  if (current.refused < current.answered * REFUSED_SHARE) return null;
  const usual = median(rows.filter((row) => row.hours !== 0 && row.answered > 0).map((row) => row.networks));
  if (current.networks < usual * TIMES_USUAL) return null;
  return { refused: current.refused, networks: current.networks, from: current.from, to: current.to };
}
