import { DETECTION_RULES, type DetectionRule, type Environment, FAKE_ACCOUNT_NETWORKS } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { FACTOR, FIFTH_SQL, NETWORKS_MIN, type Usual } from "./reading.ts";
import { OBJECT_SQL, SIGN_UP_SQL } from "./rules.ts";
import { RECENT_HOURS, SAME_TIME_HOURS, TIMES_USUAL, usualOf } from "./wave.ts";

// `fake-accounts` (slice 40, D-294): who made accounts on a sign-up route within the hour. Everything is read from the
// stored Events, through the index that holds only those that made one (`events_sign_ups`): a restart forgets nothing, and
// another process knows the same. When to ask: `sign-up-times.ts`.

export const FAKE_ACCOUNTS = DETECTION_RULES.find((rule) => rule.key === "fake-accounts") as DetectionRule;

const HOUR_MS = 3_600_000;
const MINUTE_MS = 60_000;
/** Accounts looked at in one question: the newest. */
const ACCOUNTS_MAX = 50_000;
/** So many accounts of one network within an hour are too many everywhere. */
const ACCOUNTS_ALWAYS = 1_000;
/** What others usually make is looked for this far back. */
const USUAL_MS = 7 * 24 * HOUR_MS;
/** Networks told of in one answer: those that made the most. The others follow with the next. */
const TOLD_AT_ONCE = 10;
/**
 * Whether a network asks for anything else is judged so long after its account arrived: a person needs up to a minute to
 * look around, and Shield some seconds to send it.
 */
export const JUDGED_AFTER_MS = 75_000;
/** Of a network's requests around its accounts only the newest are looked at: somebody may send thousands to the route. */
const LOOKED_AT = 200;
/** The many are looked for among the newest networks, twice as many as it takes: so an attack is not lost in a busy hour. */
const NEWEST = 2 * FAKE_ACCOUNT_NETWORKS;

export interface SignUpRoute {
  appId: string;
  environment: Environment;
  /** "METHOD /route/template", as `walkedRoute` gives it. */
  route: string;
}

/** Accounts made; `from` and `to` are the `ts` of the first and the last. */
interface Made {
  accounts: number;
  from: Date;
  to: Date;
}

export interface SignUps {
  /** Networks that made too many. */
  networks: (Made & { ipPrefix: string })[];
  /** Too many networks that made an account and asked for nothing else. */
  many: (Made & { networks: number }) | null;
  /** More networks are to be told of than one answer takes. */
  others: boolean;
}

const MADE = `app_id = $1 AND environment = $2 AND ${SIGN_UP_SQL} AND ${OBJECT_SQL.route} = $3 AND ip_prefix IS NOT NULL`;
/** Of `network`: no entry of the never block list, for the App or the whole Organization, meets it. */
const NOT_ALLOWED = `NOT EXISTS (SELECT 1 FROM allowlist_entries
    WHERE (app_id IS NULL OR app_id = $1) AND cidr::cidr && network.ip_prefix::cidr)`;

/**
 * Per network the accounts between two times that no Detection of the network told of: those of its busiest hour by the
 * time they were made, because a Shield may send hours at once. And when the last one arrived that can be judged.
 * `told` is the last Detection about many networks. Parameters: App, Environment, route, from, to, judged until.
 */
export const MADE_SQL = `WITH told AS (
    SELECT ip_prefix, max(detected_at) AS at FROM detections
    WHERE app_id = $1 AND environment = $2 AND rule = 'fake-accounts' AND route = $3 AND detected_at > $4::timestamptz
    GROUP BY ip_prefix
  ), recent AS (
    SELECT ip_prefix, ts, received_at FROM events
    WHERE ${MADE} AND received_at BETWEEN $4::timestamptz AND $5::timestamptz
    ORDER BY received_at DESC
    LIMIT ${ACCOUNTS_MAX}
  ), made AS (
    SELECT recent.*, count(*) FILTER (WHERE fresh) OVER hour AS accounts, min(ts) FILTER (WHERE fresh) OVER hour AS since
    FROM (
      SELECT recent.*, told.at IS NULL OR received_at > told.at AS fresh
      FROM recent LEFT JOIN told ON told.ip_prefix = recent.ip_prefix
    ) AS recent
    WINDOW hour AS (PARTITION BY ip_prefix ORDER BY ts RANGE BETWEEN interval '1 hour' PRECEDING AND CURRENT ROW)
  ), network AS (
    SELECT ip_prefix, max(received_at) FILTER (WHERE received_at <= $6::timestamptz) AS judged,
      max(accounts)::int AS accounts,
      (array_agg(since ORDER BY accounts DESC, ts DESC))[1] AS "from",
      (array_agg(ts ORDER BY accounts DESC, ts DESC))[1] AS "to"
    FROM made GROUP BY ip_prefix
  )
  SELECT network.*, (SELECT at FROM told WHERE ip_prefix IS NULL) AS told FROM network WHERE ${NOT_ALLOWED}`;

/** What networks made in their busiest hour of the clock (`FIFTH_SQL`). Parameters: App, Environment, route, from, to. */
export const USUAL_ACCOUNTS_SQL = `WITH recent AS (
    SELECT ip_prefix, received_at FROM events
    WHERE ${MADE} AND received_at >= $4::timestamptz AND received_at < $5::timestamptz
    ORDER BY received_at DESC
    LIMIT ${ACCOUNTS_MAX}
  ), hours AS (
    SELECT ip_prefix, count(*) AS made FROM recent GROUP BY ip_prefix, date_trunc('hour', received_at)
  ), networks AS (
    SELECT max(made) AS got FROM hours GROUP BY ip_prefix
  )
  ${FIFTH_SQL}`;

/**
 * For each span the networks that made an account in it, and those of them that asked the App for nothing else: in the hour
 * before their first and up to `JUDGED_AFTER_MS` after their last had arrived. By `ts` five minutes after are looked at, so
 * that a server whose clock is some minutes ahead of the other's hides no page. The times are worked out per network before
 * the Events are asked, so that the index serves them.
 *
 * A Detection of the route takes its time out of the last hours: an attack does not become usual while it goes on. It does
 * the day after: an App whose newcomers send nothing but the form would be told of for ever.
 */
const ALONE_SQL = `SELECT spans.hours, seen.*
  FROM unnest($4::int[], $5::timestamptz[], $6::timestamptz[], $7::timestamptz[]) AS spans(hours, since, until, told)
  CROSS JOIN LATERAL (
    SELECT count(*)::int AS networks, count(*) FILTER (WHERE alone)::int AS alone,
      COALESCE(sum(accounts) FILTER (WHERE alone), 0)::int AS accounts,
      min(first) FILTER (WHERE alone) AS "from", max(last) FILTER (WHERE alone) AS "to"
    FROM (
      SELECT network.*, NOT EXISTS (
        SELECT 1 FROM (
          SELECT payload->'request'->>'route' AS route FROM events
          WHERE app_id = $1 AND environment = $2 AND ip_prefix = network.ip_prefix
            AND ts BETWEEN network.since AND network.until AND received_at <= network.known
          ORDER BY ts DESC
          LIMIT ${LOOKED_AT}
        ) AS other
        WHERE other.route <> $8) AS alone
      FROM (
        SELECT ip_prefix, count(*) AS accounts, min(ts) AS first, max(ts) AS last,
          min(ts) - interval '1 hour' AS since, max(ts) + interval '5 minutes' AS until,
          max(received_at) + interval '${JUDGED_AFTER_MS} milliseconds' AS known
        FROM events
        WHERE ${MADE} AND received_at BETWEEN spans.since AND spans.until
        GROUP BY ip_prefix
      ) AS network
      WHERE ${NOT_ALLOWED}
    ) AS judged
  ) AS seen
  WHERE spans.hours = 0 OR spans.hours >= ${SAME_TIME_HOURS[0]} OR NOT EXISTS (
    SELECT 1 FROM detections
    WHERE app_id = $1 AND environment = $2 AND rule = 'fake-accounts' AND route = $3 AND ip_prefix IS NULL
      AND detected_at BETWEEN spans.since AND spans.told)`;

const iso = (ms: number) => new Date(ms).toISOString();

/**
 * From how many accounts within an hour one network is told of. Never more than networks used the route in the week: five
 * of a hundred that make a few accounts would raise it to hundreds for the next.
 */
async function neededOf(q: Queryable, { appId, environment, route }: SignUpRoute, at: Date): Promise<number> {
  // Not the last one to two hours: who makes them side by side would hide each other.
  const to = (Math.floor(at.getTime() / HOUR_MS) - 1) * HOUR_MS;
  const { rows } = await q.query<Usual>(USUAL_ACCOUNTS_SQL, [appId, environment, route, iso(to - USUAL_MS), iso(to)]);
  const { networks = 0, got = 0 } = rows[0] ?? {};
  if (networks < NETWORKS_MIN) return FAKE_ACCOUNTS.threshold;
  return Math.min(ACCOUNTS_ALWAYS, networks, Math.max(FAKE_ACCOUNTS.threshold, got * FACTOR));
}

/** The networks between two times that asked for nothing else, when they are an attack. */
async function findMany(
  q: Queryable,
  { appId, environment, route }: SignUpRoute,
  since: number,
  until: number,
): Promise<SignUps["many"]> {
  const hours = [0, ...RECENT_HOURS, ...SAME_TIME_HOURS];
  const before = (ms: number) => hours.map((n) => iso(ms - n * HOUR_MS));
  const { rows } = await q.query<{
    hours: number;
    networks: number;
    alone: number;
    accounts: number;
    from: Date | null;
    to: Date | null;
  }>(ALONE_SQL, [
    appId,
    environment,
    route,
    hours,
    before(since),
    before(until),
    before(until + HOUR_MS),
    route.slice(route.indexOf(" ") + 1),
  ]);
  const current = rows.find((row) => row.hours === 0);
  if (current === undefined || current.from === null || current.to === null) return null;
  const { networks, alone, accounts, from, to } = current;
  if (alone < FAKE_ACCOUNT_NETWORKS || alone * 2 < networks) return null;
  const usual = usualOf(rows.map((row) => ({ hours: row.hours, tried: row.networks, counted: row.alone })));
  return alone < usual * TIMES_USUAL ? null : { networks: alone, accounts, from, to };
}

/**
 * The accounts made on a route in the hour up to `at` that are to be told of, each once: what a Detection told of is not
 * counted again. Runs in the transaction of the App's Organization that records them, so that two processes do not tell of
 * the same ones.
 */
export async function findSignUps(q: Queryable, signUp: SignUpRoute, at: Date): Promise<SignUps> {
  const hourAgo = at.getTime() - HOUR_MS;
  const until = at.getTime() - JUDGED_AFTER_MS;
  const { rows } = await q.query<{
    ip_prefix: string;
    judged: Date | null;
    accounts: number;
    from: Date | null;
    to: Date | null;
    told: Date | null;
  }>(MADE_SQL, [signUp.appId, signUp.environment, signUp.route, iso(hourAgo), at.toISOString(), iso(until)]);

  const busy = rows.flatMap(({ ip_prefix, accounts, from, to }) =>
    accounts < FAKE_ACCOUNTS.threshold || from === null || to === null
      ? []
      : [{ ipPrefix: ip_prefix, accounts, from, to }],
  );
  const needed = busy.length === 0 ? 0 : await neededOf(q, signUp, at);
  const tooMany = busy.filter(({ accounts }) => accounts >= needed).sort((a, b) => b.accounts - a.accounts);
  const networks = tooMany.slice(0, TOLD_AT_ONCE);
  const others = tooMany.length > networks.length;

  // What came after the last that the last Detection about many judged.
  const told = (rows[0]?.told?.getTime() ?? 0) - JUDGED_AFTER_MS;
  const lasts = rows.map(({ judged }) => judged?.getTime() ?? 0).filter((last) => last > Math.max(told, 0));
  if (lasts.length < FAKE_ACCOUNT_NETWORKS) return { networks, many: null, others };
  const newest = lasts.sort((a, b) => b - a)[NEWEST - 1] ?? 0;
  // At least a minute: Shield sends its Events in batches, and a batch arrives in one instant.
  const since = Math.max(hourAgo, told + 1, Math.min(newest, until - MINUTE_MS));
  return { networks, many: await findMany(q, signUp, since, until), others };
}
