import {
  DETECTION_RULES,
  type DetectionRule,
  type DetectionRuleKey,
  ENUMERATION_STATUSES,
  LIMIT_FAILURE_STATUSES,
  parseCanarySignal,
  REPLAY_COPIES,
  REPLAY_OTHERS_ANSWERED,
  type StoredEvent,
} from "@antireverse/protocol";
import { ASCII_LOWER_SQL, asciiLower } from "./coverage.ts";

// What each managed rule counts, defined once: as a predicate over an Event (the Detector) and as the same
// condition in SQL over a stored Event's `payload` (an Incident's evidence). The thresholds, windows and
// severities live in the protocol's table.

/** Shield applied a block: it answered the request itself (with 403), so the app never saw it. */
const enforcedBlock = (event: StoredEvent) => event.decision.action === "block" && event.decision.mode === "enforce";

/**
 * Distinct Canary ids an Event counts toward `canary-touched`, in signal order. At most this many: a Shield
 * matches one request against a few decoy keys and one decoy route, and each id costs the Detector a
 * transaction, so a forged Event with 32 Canary signals cannot cost 32.
 */
export const MAX_CANARIES_PER_EVENT = 4;

/** `parseCanarySignal`'s pattern as constant SQL regex text (POSIX), for the evidence condition. */
const CANARY_SIGNAL_SQL_PATTERN = "^canary\\.touched:cny_[0-9a-f]{24}$";

/** The Canaries an Event's signals name (`canary.touched:<id>`), each once, at most `MAX_CANARIES_PER_EVENT`. */
export function touchedCanaries(event: StoredEvent): string[] {
  const ids: string[] = [];
  for (const signal of event.signals) {
    const id = parseCanarySignal(signal.id);
    if (id === null || ids.includes(id)) continue;
    ids.push(id);
    if (ids.length === MAX_CANARIES_PER_EVENT) break;
  }
  return ids;
}

/**
 * Shield enforced a Containment (slice 09): an admin already acted on this Actor or network. Such a block is
 * the response to an Incident, not a new attack: counting it would open a second Incident for one attack.
 */
const containmentBlock = (event: StoredEvent) => event.decision.containment_id !== null;

/**
 * A Virtual patch decided the request (slice 20), recorded under monitor or refused under enforce. It counts toward
 * `exploit-attempt` only: an enforced patch block is the response to a known exploit, which already opens its own
 * Incident, so it does not count toward `blocked-burst` as well. A patch whose body condition was never checked
 * (`patch_body: "unchecked"`, recorded as allow; plan A6 F2) is not an exploit attempt and never counts; nor is one
 * whose body was in a character set Shield cannot read (`"undecodable"`, plan A11 M2) — refused under enforce, that
 * block counts like any other enforced block.
 */
const patchDecision = (event: StoredEvent) =>
  (event.decision.patch_id ?? null) !== null &&
  event.decision.patch_body !== "unchecked" &&
  event.decision.patch_body !== "undecodable";

/**
 * `decision.limit_rule_id` (plan 08 amendment A7): the login protection — a failure-counting limit Rule — that matched
 * the request, or null when none did. Undefined for an Event of a Shield from before A7, which does not have the
 * member: only such an Event is judged by the coverage guess (coverage.ts).
 */
const stampOf = (event: StoredEvent): string | null | undefined =>
  (event.decision as { limit_rule_id?: string | null }).limit_rule_id;

/** Shield answered the request itself with 429: the app never saw it. */
const enforcedThrottle = (event: StoredEvent) =>
  event.decision.action === "throttle" && event.decision.mode === "enforce";

/** A limit Rule decided the request: the client was over the limit, and `rule_id` names the Rule. */
const throttleDecision = (event: StoredEvent) =>
  event.decision.action === "throttle" && event.decision.rule_id !== null;

/**
 * A 401 or 403 the app answered: Shield's own enforced block (a Rule's, a Containment's or a Virtual patch's) also
 * ends in 403, and is left out.
 */
const failedResponse = (event: StoredEvent) =>
  (LIMIT_FAILURE_STATUSES as readonly number[]).includes(event.request.status) && !enforcedBlock(event);

/**
 * What the coverage guess says of an Event of an older Shield: whether a login protection of the Policy version it
 * names covers its route, and whether its `rule_id` is one of those login protections.
 */
export interface LegacyCoverage {
  covered: boolean;
  limitRule: boolean;
}
const NOT_COVERED: LegacyCoverage = { covered: false, limitRule: false };

/**
 * How an Event counts toward `credential-stuffing` (D-064), or null when it does not:
 * - "failure": a 401 or 403 the app answered on a request a login protection matched;
 * - "throttle": a throttle by that login protection — counted once per client per window (`onceKey`), so that one
 *   client retrying against its own limit is not a wave, in Monitor mode as in Enforce mode.
 * Plain request limits count toward nothing, and nor does a throttle that names any other Rule. An Event of an older
 * Shield is judged by `legacy`.
 */
export function stuffingKind(event: StoredEvent, legacy: LegacyCoverage = NOT_COVERED): "failure" | "throttle" | null {
  const stamp = stampOf(event);
  if (stamp === null) return null;
  if (stamp !== undefined) {
    if (throttleDecision(event) && event.decision.rule_id === stamp) return "throttle";
    return failedResponse(event) ? "failure" : null;
  }
  if (throttleDecision(event)) return legacy.limitRule ? "throttle" : null;
  return failedResponse(event) && legacy.covered ? "failure" : null;
}

/**
 * A login that a login protection throttled and that was refused: by Shield under enforce, by the app's own 401 or 403
 * under monitor. `failed-signin-burst` counts these from a client's second throttle in the window on (slice 33c): the
 * first, `onceKey`'s, counts toward `credential-stuffing`, so that every Event counts toward at most one of the two.
 */
export const heldBack = (event: StoredEvent, legacy: LegacyCoverage = NOT_COVERED): boolean =>
  stuffingKind(event, legacy) === "throttle" && (enforcedThrottle(event) || failedResponse(event));

/**
 * The client and window a throttle counts once in: the actor hash (one unknown client when there is none) and the
 * fixed window of `windowS` seconds of the Event's `ts`. The evidence condition uses the same windows.
 */
export function onceKey(event: StoredEvent, windowS: number): string {
  return JSON.stringify([event.actor.ip_hash ?? null, Math.floor(Date.parse(event.ts) / (windowS * 1_000))]);
}

/**
 * Whether counting the Event depends on the coverage guess: an older Shield's failure or throttle. `matchingRules`
 * then needs to be told what the guess says.
 */
export function needsCoverage(event: StoredEvent): boolean {
  return stampOf(event) === undefined && (throttleDecision(event) || failedResponse(event));
}

/**
 * The last segment of a sign-in route by its name (slice 33b, D-284): `login`, `signin`, `logon`, `authenticate`,
 * `session` or `sessions`, in any case, with `-` or `_` anywhere. Anything else is no sign-in: a route that refuses
 * ordinary visitors all day, such as a token refresh, would look like an attack.
 */
const SIGN_IN_NAME = /^(?:login|signin|logon|authenticate|sessions?)$/;

/**
 * The sign-in route of an Event as "METHOD /route/template", or null when it is no sign-in: a login protection matched
 * the request, or it is a POST to a route with a common name for it.
 */
export function signInRoute(event: StoredEvent): string | null {
  const { method, route } = event.request;
  const name = route.replace(/\/$/, "").split("/").at(-1)?.toLowerCase().replaceAll(/[-_]/g, "") ?? "";
  const named = method === "POST" && SIGN_IN_NAME.test(name);
  return named || (stampOf(event) ?? null) !== null ? `${method} ${route}` : null;
}

/**
 * The app's answers that refuse a sign-in. Shield's own answers are left out: a network it holds back was refused by the
 * app before, and Shield records its 429 under the Rule's path, which may be a pattern and no route.
 */
const REFUSED_SIGN_IN = [...LIMIT_FAILURE_STATUSES, 429] as const;

/**
 * An object new to the client that the app refused (slice 34), on the route `walkedRoute`. A 403 that a login protection
 * matched is that protection's: it counts toward `credential-stuffing`.
 */
const refusedObject = (event: StoredEvent) =>
  event.request.new_object === true &&
  (ENUMERATION_STATUSES as readonly number[]).includes(event.request.status) &&
  !enforcedBlock(event) &&
  !enforcedThrottle(event) &&
  !(failedResponse(event) && (stampOf(event) ?? null) !== null);

/**
 * An object new to the client that the app gave it (slice 37). A redirect or "not modified" gives nothing. Without a tag
 * nobody can say how many different ones they are, and without a hash of the client whose they are.
 */
const givenObject = (event: StoredEvent) =>
  event.actor.ip_prefix !== null &&
  typeof event.actor.ip_hash === "string" &&
  event.request.new_object === true &&
  event.request.object_tag !== undefined &&
  event.request.method === "GET" &&
  event.request.status >= 200 &&
  event.request.status < 300;

/**
 * The end of a sign-up route by its name (slice 40, D-294), after `-` and `_` are gone and capitals are small. The index
 * `events_sign_ups` has the same text as its condition: a change here needs a migration that makes the index anew.
 */
const SIGN_UP_NAME =
  "(^|/)(register|registrations?|signups?|(create|new)(account|user)|(accounts?|users?)(/(create|new))?)/?$";
const SIGN_UP_PATTERN = new RegExp(SIGN_UP_NAME);

/** An account that the app made: a POST to a route with a common name for it, answered with 2xx or 3xx. */
const madeAccount = (event: StoredEvent) =>
  event.actor.ip_prefix !== null &&
  event.request.method === "POST" &&
  event.request.status >= 200 &&
  event.request.status < 400 &&
  SIGN_UP_PATTERN.test(asciiLower(event.request.route).replace(/[-_]/g, ""));

/**
 * A copy of a signed request that a browser or a proxy hardly sends by itself (slice 41): another one with its signature
 * was answered, or it is the tenth. An older Shield says neither. Not what a Containment refused, as for `blocked-burst`:
 * a block that works opens no Incident. Nor what a Virtual patch decided: that is an exploit attempt.
 */
const countedCopy = (event: StoredEvent): boolean =>
  event.signature?.status === "replayed" &&
  ((event.signature.others_answered ?? 0) >= 1 || (event.signature.copy ?? 0) >= REPLAY_COPIES) &&
  !containmentBlock(event) &&
  !patchDecision(event);

/** One such copy is enough to tell of. */
export const tellsAlone = ({ signature }: StoredEvent): boolean =>
  (signature?.others_answered ?? 0) >= REPLAY_OTHERS_ANSWERED || (signature?.copy ?? 0) >= REPLAY_COPIES;

/** The route of an Event as "METHOD /route/template". */
export const walkedRoute = (event: StoredEvent): string => `${event.request.method} ${event.request.route}`;

/** `legacy`: what the coverage guess says of an Event of an older Shield; only two rules ask. */
const COUNTS: Record<DetectionRuleKey, (event: StoredEvent, legacy: LegacyCoverage) => boolean> = {
  // A copy that `replayed-request` tells of is left out by the Detector.
  "blocked-burst": (event) => enforcedBlock(event) && !containmentBlock(event) && !patchDecision(event),
  // A 401 or 403 from the app. Shield's own enforced block also ends in 403; counting it here would open a
  // second Incident for one blocked attack. Nor does a failure on a request a login protection matched (D-064): it
  // counts toward `credential-stuffing`, so that one wave of failed logins opens one Incident. Only a client that tries
  // on after that protection throttled it counts here (`heldBack`; the Detector leaves out its first throttle): it is no
  // wave, but no less than on an App without the protection.
  "failed-signin-burst": (event, legacy) => {
    if (throttleDecision(event)) return heldBack(event, legacy);
    const stamp = stampOf(event);
    return failedResponse(event) && (stamp === undefined ? !legacy.covered : stamp === null);
  },
  // Counted once per Canary it names (`touchedCanaries`); whether the Canary is the Event's own App
  // Environment's is checked in the tenant transaction.
  "canary-touched": (event) => touchedCanaries(event).length > 0,
  // Counts Clone Beacon reports (`POST /v1/beacon`), never Events: no Event opens a clone Incident.
  "clone-origin": () => false,
  // Counts new Critical or High Findings (slice 19), never Events: no Event opens a vulnerable-component Incident.
  "vulnerable-component": () => false,
  // Counted per (App, Environment, advisory of the patch); the advisory is resolved in the tenant transaction.
  "exploit-attempt": patchDecision,
  // A failure or a throttle of a login protection (`stuffingKind`); the Detector counts a throttle once per client.
  "credential-stuffing": (event, legacy) => stuffingKind(event, legacy) !== null,
  // Counts integrity reports of an attestation (slice 21a), never Events: no Event opens a tampered-build Incident.
  "tampered-build": () => false,
  // Counted once per network and sign-in route (`signInRoute`); the Detector asks the database for the rest.
  "distributed-stuffing": (event) =>
    (REFUSED_SIGN_IN as readonly number[]).includes(event.request.status) &&
    !enforcedBlock(event) &&
    !enforcedThrottle(event) &&
    signInRoute(event) !== null,
  // Counted per client and route, and for `failed-signin-burst` as well when it is a 403: the Detector settles which.
  enumeration: refusedObject,
  // Counted per client and route by the readers' counters (`reading.ts`), not in a window of Events.
  scraping: givenObject,
  // Counted per route, to know when to ask; the numbers come from the stored Events (`sign-ups.ts`).
  "fake-accounts": madeAccount,
  // Counted per client and route; the Incident is about the route.
  "replayed-request": countedCopy,
};

const ENFORCED_BLOCK_SQL = "(payload->'decision'->>'action' = 'block' AND payload->'decision'->>'mode' = 'enforce')";
/** `containmentBlock`: `->>` is SQL NULL both for a JSON null and for a member an older Event does not have. */
const CONTAINMENT_BLOCK_SQL = "(payload->'decision'->>'containment_id' IS NOT NULL)";
/** `patchDecision`, likewise. */
const PATCH_DECISION_SQL =
  "(payload->'decision'->>'patch_id' IS NOT NULL AND COALESCE(payload->'decision'->>'patch_body', 'checked') NOT IN ('unchecked', 'undecodable'))";

/**
 * `countedCopy` over the `payload` column of `events`. Word for word the condition of the index `events_copies`:
 * PostgreSQL uses it for a query that has this one.
 */
export const REPLAY_SQL = `(payload->'signature'->>'status' = 'replayed'
    AND (COALESCE((payload->'signature'->>'others_answered')::int, 0) >= 1
      OR COALESCE((payload->'signature'->>'copy')::int, 0) >= ${REPLAY_COPIES})
    AND NOT ${CONTAINMENT_BLOCK_SQL} AND NOT ${PATCH_DECISION_SQL})`;

/** SQL over the payload column `c` (`payload`, or a qualified one). `->>` is SQL NULL for JSON null and for absence. */
const sql = {
  /** `stampOf` is undefined: an older Shield's Event. */
  unstamped: (c: string) => `(NOT jsonb_exists(${c}->'decision', 'limit_rule_id'))`,
  stamp: (c: string) => `(${c}->'decision'->>'limit_rule_id')`,
  enforcedBlock: (c: string) => `(${c}->'decision'->>'action' = 'block' AND ${c}->'decision'->>'mode' = 'enforce')`,
  enforcedThrottle: (c: string) =>
    `(${c}->'decision'->>'action' = 'throttle' AND ${c}->'decision'->>'mode' = 'enforce')`,
  throttle: (c: string) => `(${c}->'decision'->>'action' = 'throttle' AND ${c}->'decision'->>'rule_id' IS NOT NULL)`,
  failed: (c: string) =>
    `((${c}->'request'->>'status') IN (${LIMIT_FAILURE_STATUSES.map((status) => `'${status}'`).join(", ")}) AND NOT ${sql.enforcedBlock(c)})`,
  /** `covers` of coverage.ts: a login protection of the version the Event names covers its method and route. */
  covered: (param: string, c: string) => `EXISTS (
    SELECT 1 FROM jsonb_array_elements(${param}::jsonb) AS limited
    WHERE limited->>'v' = ${c}->'decision'->>'policy_version'
      AND (jsonb_array_length(limited->'m') = 0
        OR jsonb_exists(limited->'m', ${c}->'request'->>'method')
        OR (${c}->'request'->>'method' = 'HEAD' AND jsonb_exists(limited->'m', 'GET')))
      AND ${ASCII_LOWER_SQL(`${c}->'request'->>'route'`)} ~ (limited->>'p'))`,
  /** `namesRule` of coverage.ts: the Event's `rule_id` is a login protection of the version it names. */
  namesLimitRule: (param: string, c: string) => `EXISTS (
    SELECT 1 FROM jsonb_array_elements(${param}::jsonb) AS limited
    WHERE limited->>'v' = ${c}->'decision'->>'policy_version' AND limited->>'i' = ${c}->'decision'->>'rule_id')`,
  /** `stuffingKind` is "throttle". */
  stuffingThrottle: (param: string, c: string) =>
    `(${sql.throttle(c)} AND ((${sql.stamp(c)} IS NOT NULL AND ${c}->'decision'->>'rule_id' = ${sql.stamp(c)}) OR (${sql.unstamped(c)} AND ${sql.namesLimitRule(param, c)})))`,
  /** `stuffingKind` is "failure". */
  stuffingFailure: (param: string, c: string) =>
    `(NOT ${sql.stuffingThrottle(param, c)} AND ${sql.failed(c)} AND ((${sql.stamp(c)} IS NOT NULL) OR (${sql.unstamped(c)} AND NOT ${sql.throttle(c)} AND ${sql.covered(param, c)})))`,
  /** The fixed window of `onceKey`, from the Event's own `ts`. */
  window: (c: string, windowS: number) =>
    `floor(extract(epoch FROM (${c}->>'ts')::timestamptz) * 1000 / ${windowS * 1_000})`,
};

/**
 * The app's answers on one sign-in route (the parameter `route` holds `signInRoute`), over the `payload` column of
 * `events`: `answered` holds for all of them, and among those `refused`, and `accepted` for 2xx or 3xx. Any other
 * answer, such as 400 or 500, is neither.
 */
export const signInSql = (route: `$${number}`) => {
  const own = `(${sql.enforcedBlock("payload")} OR ${sql.enforcedThrottle("payload")})`;
  const status = "payload->'request'->>'status'";
  const statuses = REFUSED_SIGN_IN.map((code) => `'${code}'`).join(", ");
  return {
    answered: `(payload->'request'->>'method' || ' ' || (payload->'request'->>'route') = ${route} AND NOT ${own})`,
    refused: `(${status} IN (${statuses}))`,
    accepted: `(${status} ~ '^[23]')`,
  };
};

/**
 * A client's objects on a route, over the `payload` column of `events`: `refused` is `refusedObject` without the route,
 * and `served` an object new to the client that it got (2xx or 3xx). Any other answer, such as 400 or 500, is neither.
 * `given` is what `scraping` counts.
 */
export const OBJECT_SQL = {
  refused: `(payload->'request'->>'new_object' = 'true'
    AND payload->'request'->>'status' IN (${ENUMERATION_STATUSES.map((status) => `'${status}'`).join(", ")})
    AND NOT ${sql.enforcedBlock("payload")} AND NOT ${sql.enforcedThrottle("payload")}
    AND NOT (${sql.failed("payload")} AND ${sql.stamp("payload")} IS NOT NULL))`,
  served: "(payload->'request'->>'new_object' = 'true' AND payload->'request'->>'status' ~ '^[23]')",
  /** `givenObject`. */
  given: `(payload->'request'->>'new_object' = 'true' AND payload->'request'->>'object_tag' IS NOT NULL
    AND payload->'actor'->>'ip_hash' IS NOT NULL
    AND payload->'request'->>'method' = 'GET' AND payload->'request'->>'status' ~ '^2')`,
  route: "(payload->'request'->>'method' || ' ' || (payload->'request'->>'route'))",
} as const;

/**
 * `madeAccount` over the `payload` column of `events`, whether the network is known or not. Word for word the condition
 * of the index `events_sign_ups`: PostgreSQL uses it for a query that has this one.
 */
export const SIGN_UP_SQL = `(payload->'request'->>'method' = 'POST' AND payload->'request'->>'status' ~ '^[23]'
    AND translate(payload->'request'->>'route', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ-_', 'abcdefghijklmnopqrstuvwxyz')
      ~ '${SIGN_UP_NAME}')`;

/** The window `credential-stuffing` counts a client's throttles once in, in seconds. */
export const STUFFING_WINDOW_S = DETECTION_RULES.find((rule) => rule.key === "credential-stuffing")?.window_s ?? 300;

/**
 * After `credential-stuffing` was reached for a network, how long the throttled logins of its clients belong to that
 * wave and count toward no burst. The Detector renews it while two clients or more go on.
 */
export const WAVE_COVERS_MS = 600_000;

/** Where the evidence of a login Incident is looked for, as SQL: constant text over the caller's parameters. */
export interface LoginScope {
  /** A condition over `events`: the Incident's App, Environment and prefix, from `STUFFING_WINDOW_S` before its span. */
  events: string;
  /** A multirange of `received_at` in which throttled logins belonged to a wave, or NULL for none. */
  waves: string;
}

/**
 * `onceKey` over the stored Events: the ids of the throttles that are the first of their client (actor hash) in their
 * fixed window, by `ts` and then `event_id`. One pass over the scope, not one for each Event: an attack of hours has
 * tens of thousands.
 */
function firstOfClient(param: string, scope: LoginScope): string {
  const client = "payload->'actor'->'ip_hash'";
  const window = sql.window("payload", STUFFING_WINDOW_S);
  return `event_id IN (
    SELECT DISTINCT ON (${client}, ${window}) event_id FROM events
    WHERE ${scope.events} AND ${sql.stuffingThrottle(param, "payload")}
    ORDER BY ${client}, ${window}, ts, event_id)`;
}

/**
 * `needsCoverage`: the Events whose counting depends on the coverage guess. The evidence query uses it to find the
 * Policy versions it has to read.
 */
export const NEEDS_COVERAGE_SQL = `(${sql.unstamped("payload")} AND (${sql.throttle("payload")} OR ${sql.failed("payload")}))`;

/**
 * The same conditions as `COUNTS`, over the `payload` column of `events`. Constant text: no value goes in.
 * `clone-origin`, `vulnerable-component` and `tampered-build` have none: their Incidents have no Events as evidence.
 * `canary-touched`, `credential-stuffing`, `failed-signin-burst`, `distributed-stuffing`, `enumeration`, `scraping`,
 * `fake-accounts` and `replayed-request` take a parameter and are written in `ruleConditionSql`.
 */
const COUNTS_SQL: Record<
  Exclude<
    DetectionRuleKey,
    | "canary-touched"
    | "clone-origin"
    | "vulnerable-component"
    | "credential-stuffing"
    | "failed-signin-burst"
    | "tampered-build"
    | "distributed-stuffing"
    | "enumeration"
    | "scraping"
    | "fake-accounts"
    | "replayed-request"
  >,
  string
> = {
  "blocked-burst": `(${ENFORCED_BLOCK_SQL} AND NOT ${CONTAINMENT_BLOCK_SQL} AND NOT ${PATCH_DECISION_SQL})`,
  "exploit-attempt": PATCH_DECISION_SQL,
};

/**
 * The managed rules an Event counts toward, in the order of `DETECTION_RULES`. `legacy` is what the coverage guess
 * says of it; it matters only when `needsCoverage(event)`. For `credential-stuffing` a throttle still counts only
 * once per client per window (`onceKey`), which the Detector keeps.
 */
export function matchingRules(event: StoredEvent, legacy: LegacyCoverage = NOT_COVERED): DetectionRule[] {
  return DETECTION_RULES.filter((rule) => COUNTS[rule.key](event, legacy));
}

const isParam = (param: string | undefined): param is `$${number}` =>
  param !== undefined && /^\$[1-9][0-9]*$/.test(param);

/**
 * An SQL condition over `events.payload` that holds exactly for the Events `rule` counts. The condition itself is
 * constant text; eight rules take a query parameter, named by `param` (e.g. "$6"):
 * - `canary-touched` is about one Canary: the Events carrying its signal, `canary.touched:<id>`, whose text is the
 *   parameter;
 * - `credential-stuffing` is about the login protections of the Policy versions its older Shield's Events name: the
 *   parameter is the JSON text of an array of `CoverageEntry` (coverage.ts). With the `scope` of an
 *   Incident a throttle counts only as its client's first in its window, as in the Detector; without it every such
 *   throttle holds.
 * - `failed-signin-burst` takes the same parameter: a failure those Rules cover is not its Event, but a refused login
 *   that they throttled is. With `scope`, a client's first throttle in its window is left out, and so is a wave's;
 * - `distributed-stuffing` and `replayed-request` are about one route: the parameter is its name (`signInRoute`,
 *   `walkedRoute`);
 * - `enumeration`, `scraping` and `fake-accounts` are about the routes their Detections name: the parameter is the id of
 *   the Incident.
 */
export function ruleConditionSql(rule: DetectionRuleKey, param?: `$${number}`, scope?: LoginScope): string {
  if (rule === "clone-origin") throw new TypeError("clone-origin counts Clone Beacon reports, not Events.");
  if (rule === "vulnerable-component") throw new TypeError("vulnerable-component counts Findings, not Events.");
  if (rule === "tampered-build") throw new TypeError("tampered-build counts integrity reports, not Events.");
  if (rule === "credential-stuffing") {
    if (!isParam(param)) throw new TypeError("credential-stuffing needs the parameter holding the limit Rules.");
    const c = "payload";
    const throttle =
      scope === undefined
        ? sql.stuffingThrottle(param, c)
        : `(${sql.stuffingThrottle(param, c)} AND ${firstOfClient(param, scope)})`;
    return `(${sql.stuffingFailure(param, c)} OR ${throttle})`;
  }
  if (rule === "failed-signin-burst") {
    if (!isParam(param)) throw new TypeError("failed-signin-burst needs the parameter holding the limit Rules.");
    const c = "payload";
    const failure = `(${sql.failed(c)} AND NOT ${sql.throttle(c)} AND ((${sql.unstamped(c)} AND NOT ${sql.covered(param, c)}) OR (NOT ${sql.unstamped(c)} AND ${sql.stamp(c)} IS NULL)))`;
    const held = `(${sql.stuffingThrottle(param, c)} AND (${sql.enforcedThrottle(c)} OR ${sql.failed(c)}))`;
    if (scope === undefined) return `(${failure} OR ${held})`;
    const ofWave = `COALESCE(${scope.waves} @> received_at, false)`;
    return `(${failure} OR (${held} AND NOT ${ofWave} AND NOT (${firstOfClient(param, scope)})))`;
  }
  if (rule === "distributed-stuffing") {
    if (!isParam(param)) throw new TypeError("distributed-stuffing needs the parameter holding the route.");
    const { answered, refused } = signInSql(param);
    return `(${answered} AND ${refused})`;
  }
  if (rule === "replayed-request") {
    if (!isParam(param)) throw new TypeError("replayed-request needs the parameter holding the route.");
    return `(${REPLAY_SQL} AND ${OBJECT_SQL.route} = ${param})`;
  }
  if (rule === "enumeration" || rule === "scraping" || rule === "fake-accounts") {
    if (!isParam(param)) throw new TypeError(`${rule} needs the parameter holding the Incident.`);
    const counted = { enumeration: OBJECT_SQL.refused, scraping: OBJECT_SQL.given, "fake-accounts": SIGN_UP_SQL }[rule];
    return `(${counted} AND ${OBJECT_SQL.route} IN (SELECT route FROM detections WHERE incident_id = ${param}))`;
  }
  if (rule !== "canary-touched") return COUNTS_SQL[rule];
  if (!isParam(param)) throw new TypeError("canary-touched needs the parameter holding the Canary's signal id.");
  const signalParam = param;
  // Same rule as `touchedCanaries`: the Canary counts only if it is among the Event's first
  // MAX_CANARIES_PER_EVENT distinct Canary signals, in signal order (plan 07 amendment A12).
  return `(payload->'signals' @> jsonb_build_array(jsonb_build_object('id', ${signalParam}::text)) AND ${signalParam}::text IN (
    SELECT first.id FROM (
      SELECT s->>'id' AS id, min(ord) AS at
      FROM jsonb_array_elements(payload->'signals') WITH ORDINALITY AS t(s, ord)
      WHERE s->>'id' ~ '${CANARY_SIGNAL_SQL_PATTERN}'
      GROUP BY s->>'id'
      ORDER BY min(ord)
      LIMIT ${MAX_CANARIES_PER_EVENT}
    ) AS first))`;
}
