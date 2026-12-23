import type { DetectionRule, Environment } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { signInSql } from "./rules.ts";

// `distributed-stuffing` (slice 33b, D-284): what the Detector cannot know from the refused sign-ins it counted in
// memory. Which of the networks got in after all, how many others did, and how many are refused there at other times.
// All of it is read from the stored Events, so a restart forgets none of it.

/** The earlier spans that say what is usual, in hours before now: the median of these, … */
export const RECENT_HOURS = [1, 2, 3, 6, 12] as const;
/** … and each of these by itself: yesterday and a week ago, at the same time of the day. */
export const SAME_TIME_HOURS = [24, 168] as const;
/** The shortest span looked at: Shield sends its Events in batches, and a batch arrives in one instant. */
export const WAVE_SPAN_MIN_MS = 60_000;
/** After a look at a route, whatever it said, none for this long. */
export const WAVE_QUIET_MS = 60_000;
/** An attack: at least this share of the networks that tried is kept out, … */
const KEPT_OUT_SHARE = 0.5;
/** … and they are at least this many times the usual ones. */
export const TIMES_USUAL = 3;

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
 * What is usual of the numbers `counted` in earlier spans: the median of the last hours, or yesterday's or last week's
 * where that is more. A span in which nobody `tried` says nothing.
 */
export function usualOf(spans: readonly { hours: number; tried: number; counted: number }[]): number {
  const earlier = (hours: readonly number[]) =>
    spans.filter((span) => span.tried > 0 && hours.includes(span.hours)).map((span) => span.counted);
  return Math.max(median(earlier(RECENT_HOURS)), ...earlier(SAME_TIME_HOURS));
}

/**
 * The refused sign-ins of a route received in the `spanMs` up to `at`, when they are an attack; null when they are not.
 *
 * Networks are compared, not requests: one address that sends a thousand good or broken sign-ins is one network, and
 * cannot hide the others. A network is kept out when more of its sign-ins were refused than accepted, so that neither a
 * mistyped password nor a second factor asked for with a 401 makes one. It is no attack when most networks get in, or
 * when a third as many are kept out at other times. A time at which nobody used the route says nothing. Nor does one
 * that a Detection of this route covers: an attack of days would become usual, and its Incident would stop while it goes
 * on. Runs in a transaction of the App's Organization.
 */
export async function findWave(
  q: Queryable,
  { appId, environment, route }: { appId: string; environment: Environment; route: string },
  at: Date,
  spanMs: number,
  rule: Pick<DetectionRule, "threshold" | "window_s">,
): Promise<Wave | null> {
  const { answered, accepted, refused } = signInSql("$3");
  // The times are worked out here. From 16.16 on PostgreSQL uses no index for a time that a query works out for each span:
  // under row-level security it takes only what a leakproof operator compares, and its arithmetic is not leakproof.
  const hours = [0, ...RECENT_HOURS, ...SAME_TIME_HOURS];
  const before = (ms: number) => hours.map((n) => new Date(at.getTime() - n * 3_600_000 + ms).toISOString());
  const { rows } = await q.query<{
    hours: number;
    tried: number;
    kept_out: number;
    networks: number;
    refused: number;
    from: Date | null;
    to: Date | null;
  }>(
    `SELECT spans.hours, seen.*
     FROM unnest($4::int[], $5::timestamptz[], $6::timestamptz[], $7::timestamptz[]) AS spans(hours, since, until, told)
     CROSS JOIN LATERAL (
       SELECT count(*)::int AS tried,
         count(*) FILTER (WHERE refused > accepted)::int AS kept_out,
         count(*) FILTER (WHERE refused > 0)::int AS networks,
         COALESCE(sum(refused), 0)::int AS refused,
         min("from") AS "from", max("to") AS "to"
       FROM (
         SELECT count(*) FILTER (WHERE ${refused}) AS refused,
           count(*) FILTER (WHERE ${accepted}) AS accepted,
           min(ts) FILTER (WHERE ${refused}) AS "from",
           max(ts) FILTER (WHERE ${refused}) AS "to"
         FROM events
         WHERE app_id = $1 AND environment = $2 AND received_at BETWEEN spans.since AND spans.until
           AND ${answered} AND (${refused} OR ${accepted}) AND payload->'actor'->>'ip_prefix' IS NOT NULL
         GROUP BY payload->'actor'->>'ip_prefix'
       ) AS network
     ) AS seen
     WHERE spans.hours = 0 OR NOT EXISTS (
       SELECT 1 FROM detections
       WHERE app_id = $1 AND environment = $2 AND rule = 'distributed-stuffing' AND route = $3
         AND detected_at BETWEEN spans.since AND spans.told)`,
    [appId, environment, route, hours, before(-spanMs), before(0), before(rule.window_s * 1_000)],
  );
  const current = rows.find((row) => row.hours === 0);
  // The Detector counted the bus. What counts is what is stored: a batch may not be there yet.
  if (current === undefined || current.networks < rule.threshold) return null;
  if (current.from === null || current.to === null) return null;
  if (current.kept_out < current.tried * KEPT_OUT_SHARE) return null;
  const usual = usualOf(rows.map(({ hours, tried, kept_out }) => ({ hours, tried, counted: kept_out })));
  if (current.kept_out < usual * TIMES_USUAL) return null;
  return { refused: current.refused, networks: current.networks, from: current.from, to: current.to };
}
