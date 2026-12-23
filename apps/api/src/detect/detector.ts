import {
  DETECTION_RULES,
  type DetectionRule,
  type DetectionRuleKey,
  ENUMERATION_REFUSED,
  type StoredEvent,
} from "@antireverse/protocol";
import type { EventBus } from "../bus.ts";
import type { Db } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import type { Notifier } from "../notify/notifier.ts";
import { exploitAdvisory } from "../patches/activation.ts";
import { PATCH_CATALOG, type PatchCatalog } from "../patches/catalog.ts";
import type { SloSink } from "../slo/recorder.ts";
import { findCanaryBuild } from "../stores/canaries.ts";
import { recordDetection, replaysResolvedAt } from "../stores/incidents.ts";
import { currentVersion, findPolicyRules } from "../stores/policies.ts";
import { type CopyRoute, createCopyCounts, type Tally } from "./copies.ts";
import { type Coverage, covers, limitCoverage, namesRule } from "./coverage.ts";
import { isCrawlerNetwork } from "./crawlers.ts";
import {
  addRead,
  createUsualReads,
  enoughToldOf,
  forgetReads,
  mayReadAll,
  READ_MAX,
  type Reader,
  readWithinHour,
  SHARED_MS,
  type SpanRead,
} from "./reading.ts";
import { type Recorded, recordAllAndAlert, recordAndAlert } from "./record.ts";
import {
  type LegacyCoverage,
  matchingRules,
  needsCoverage,
  onceKey,
  STUFFING_WINDOW_S,
  signInRoute,
  stuffingKind,
  tellsAlone,
  touchedCanaries,
  WAVE_COVERS_MS,
  walkedRoute,
} from "./rules.ts";
import { createSignUpTimes } from "./sign-up-times.ts";
import { FAKE_ACCOUNTS, findSignUps, type SignUpRoute } from "./sign-ups.ts";
import { createWalkCheck, type Walker, walkIsTold } from "./walk.ts";
import { findWave, WAVE_QUIET_MS, WAVE_SPAN_MIN_MS } from "./wave.ts";
import { createWindows } from "./windows.ts";

// The Detector: counts Events per (Organization, App, Environment, rule, Canary, network prefix) in a sliding
// window and records one Detection each time a managed rule's threshold is reached, grouped into an Incident.
// The Canary is null except for `canary-touched`, which counts each Canary an Event's signals name; in the
// tenant transaction it checks that the Canary is the Event's own App Environment's, and records nothing for an
// unknown or foreign id.
// `distributed-stuffing` (slice 33b) counts per sign-in route instead of per prefix, and each prefix once. At its
// threshold the transaction reads how the route's sign-ins went as a whole (`wave.ts`) and records nothing when that
// is no attack; then the route is not counted for `WAVE_QUIET_MS`, so that a large App costs one such read a minute.
// `failed-signin-burst` (slice 33c) also counts a client that tries on after a login protection throttled it, unless
// `credential-stuffing` was reached for its network a short time ago (`WAVE_COVERS_MS`): that wave has its Incident.
// `enumeration` (slice 34) counts per client and route. At its threshold the transaction asks what the client got there
// and how others fared (`walk.ts`). Then the window asks nothing for 10 seconds, and twice as long after each answer, up
// to a minute; it goes on counting, so that a client that got a lot at first is asked about again. A network that walks
// on gets a Detection a minute at most for each route.
// Its windows have bounds of their own: every missing object opens one, and they must not push out those of other rules.
// A 403 counts toward `failed-signin-burst` as well: when that is reached and at least half of it is one client's new
// objects on one route, the same questions are asked first. A walk is recorded under the new name, unless a Detection
// says so already, and the rest of the burst counts on; otherwise the burst is recorded as ever.
// `scraping` (slice 37) counts what the app gave, per client and route, for an hour. Ordinary visitors do that all day: so
// it keeps numbers and no Events (`reading.ts`), and has bounds of its own as well. Once a minute it writes how much each
// network got. At its threshold it asks how much is usual on the route, and asks again when the client got as much as it
// takes, or after ten minutes.
// `fake-accounts` (slice 40) reads all of its numbers from the stored Events (`sign-ups.ts`). In memory it only knows when
// to ask (`sign-up-times.ts`), and a clock of its own asks when nobody comes any more. One question may find several
// networks, and the many.
// `replayed-request` (slice 41) has its counts in `copies.ts`, and the same clock: what comes in the minute after a
// Detection is told when it is over. Shield refuses copies where a Rule says so: those that are told there do not count
// toward `blocked-burst` as well. The others do, such as one copy each of twenty requests to twenty routes.
// It runs on the bus, after the ingest transaction committed, and never on the ingest path: an error here is
// logged without data and swallowed. Its memory is bounded: at most `maxKeysPerOrg` windows per Organization
// (over it, that Organization's least recently updated window is evicted), at most `maxKeys` windows in all
// (over it, the least recently updated window of the Organization holding the most is evicted), and at most
// `threshold` entries per window (a window is cleared when it crosses). One Organization flooding distinct
// prefixes therefore only ever evicts its own windows, never another Organization's.
//
// Credential stuffing (slice 08, plan amendment A7, D-064). A Shield of A7 stamps `decision.limit_rule_id` with the
// login protection that matched a request, and the Event is judged by that alone (`stuffingKind`). A throttle counts
// once per client per window: each window keeps the clients' keys (`onceKey`) with its entries.
//
// The coverage guess, for an Event of an older Shield (no `limit_rule_id` member) only: `credential-stuffing` counts
// a 401 or 403 on a route a login protection covers and a throttle that names one, and `failed-signin-burst` leaves
// such a failure to it. Which Rules those are is not in the Event: the Detector reads the Rules of the Policy version
// the Event names (`decision.policy_version`), in the Event's Organization, and keeps its login protections
// (`coverage.ts` says how a route is judged). Only such an Event with a network prefix asks; version 0 (the built-in
// Policy) has no Rules.
//
// - A published version never changes: it is read once and kept.
// - The same read gives the App Environment's latest published version, believed for `LATEST_VERSION_MS`. A version
//   above it was never published: its Events are judged not covered without a read. So made-up versions cost one
//   read per App Environment per `LATEST_VERSION_MS`, however many are named; and the Events of a version published
//   less than that ago may be judged not covered (they then count as failed sign-ins, where they are failures).
// - A publish or rollback through this process tells the Detector the new latest version at once
//   (`policyPublished`), so that window only exists for a version published by another process.
// - Reads of one App Environment run one after the other, so Events that arrive together share them.
// - Everything is kept per Organization, so that no Organization can evict or hold back another's: versions up to a
//   weight of `COVERAGE_VERSIONS_PER_ORG` (a version weighs its number of login protections, at least 1, so that a
//   few hundred versions of an ordinary Policy stay kept: review F9), and `COVERAGE_APPS_PER_ORG` latest versions (least recently used first
//   out), and at most `COVERAGE_WAITING_PER_ORG` Events waiting for a read. Over all Organizations: at most
//   `COVERAGE_ORGS` Organizations' coverage (the least recently used one with nothing waiting is dropped) and
//   `COVERAGE_WAITING_MAX` waiting Events.
// - An Event that waits counts toward every other rule at once, and toward the two rules that depend on coverage
//   when its read returns, with its own time of arrival. An Event over a waiting bound, and one whose read failed
//   (logged without data), is judged not covered.

export interface DetectorDeps {
  db: Db;
  bus: EventBus;
  /** Told about every newly opened Incident, after its transaction committed. */
  notifier: Pick<Notifier, "incidentOpened">;
  /** Places Events in the sliding windows (time of arrival) and stamps `detected_at`. Default: the system clock. */
  now?: (() => Date) | undefined;
  logger?: Logger | undefined;
  /** Windows kept at once, all Organizations together. Default 10,000. */
  maxKeys?: number | undefined;
  /** Windows kept at once for one Organization. Default 1,000. */
  maxKeysPerOrg?: number | undefined;
  /**
   * How often it asks what is due though no Event comes (`fake-accounts`, `replayed-request`). Default: every 5 seconds,
   * and with a `now` of the caller's never: then `flush` does.
   */
  askEveryMs?: number | undefined;
  /** The Virtual patch catalog, for the advisory of an `exploit-attempt` Event. Default: `PATCH_CATALOG`. */
  patches?: PatchCatalog | undefined;
  /**
   * Slice 18d, SLO-05: told each Detection written (good when recorded within `DETECTION_GOOD_MS` of its triggering
   * Event's `received_at`) or failed (bad). Nothing when the write records nothing.
   */
  slo?: SloSink | undefined;
  /**
   * Slice 18g (D-116): Events of an Organization the API itself owns (the synthetic probes') are not looked at:
   * no Detection, no Incident and so no alert is ever made for one.
   */
  isSystemOrganization?: ((organizationId: string) => boolean) | undefined;
}

/** How often the Detector asks what is due without an Event. */
const ASK_EVERY_MS = 5_000;

/**
 * SLO-05's bound (PB-14): a Detection recorded within 10 s of its triggering Event's receipt. For `fake-accounts`, which
 * rests between its questions and judges after a minute, within 10 s of the time at which it could first be asked for; for
 * what `replayed-request` counted while a route rested, of the end of the rest.
 */
export const DETECTION_GOOD_MS = 10_000;

/** A Policy version that was just published (or rolled back to): the App Environment's new latest version. */
export interface PolicyPublished {
  organizationId: string;
  appId: string;
  environment: StoredEvent["environment"];
  version: number;
}

export interface Detector {
  /** Subscribes to every Event on the bus. Returns the function that stops it; calling it twice is harmless. */
  start(): () => void;
  /** Asks what is due, and resolves when every Detection write started so far has finished (committed or failed). */
  flush(): Promise<void>;
  /** Windows currently kept, all Organizations together: never more than `maxKeys`. */
  trackedKeys(): number;
  /**
   * Forgets everything kept for an Organization: its windows and its Policy coverage (slice 18b: called once the
   * Organization is purged). Coverage that Events are waiting on is left to finish.
   */
  forget(organizationId: string): void;
  /**
   * Tells the Detector the latest published version of an App Environment, after the publishing transaction
   * committed: Events that name it are judged by its Rules at once, without waiting for the belief in an older
   * latest version to run out. Never lowers a version it believes.
   */
  policyPublished(policy: PolicyPublished): void;
  /** Events currently waiting for a Policy version to be read: never more than `COVERAGE_WAITING_MAX`. */
  waitingEvents(): number;
}

export const DEFAULT_MAX_KEYS = 10_000;
export const DEFAULT_MAX_KEYS_PER_ORG = 1_000;
/**
 * The weight of the Policy versions kept for one Organization: a version weighs its number of login protections, and
 * at least 1. So an Organization keeps up to this many versions, and at most this many compiled patterns.
 */
export const COVERAGE_VERSIONS_PER_ORG = 256;
/** App Environments whose latest published version is kept for one Organization. */
export const COVERAGE_APPS_PER_ORG = 200;
/** Organizations whose coverage is kept at once. */
export const COVERAGE_ORGS = 1_000;
/** How long the latest published version of an App Environment is believed. */
export const LATEST_VERSION_MS = 10_000;
/** Events of one Organization that may wait for a Policy version to be read. */
export const COVERAGE_WAITING_PER_ORG = 1_000;
/** Events that may wait for a Policy version to be read, all Organizations together. */
export const COVERAGE_WAITING_MAX = 10_000;

/** The rules whose counting depends on coverage: an Event that waits for its Policy counts toward these afterwards. */
const dependsOnCoverage = (rule: DetectionRule): boolean =>
  rule.key === "credential-stuffing" || rule.key === "failed-signin-burst";

/** What the Detector knows of one Organization's Policies. Maps are in order of use, oldest first. */
interface OrgCoverage {
  /** The login protections of published versions, by (App, Environment, version). */
  versions: Map<string, Coverage>;
  /** The weight of `versions`: each version's number of login protections, at least 1. */
  weight: number;
  /** The latest published version of an App Environment, believed until `until`. */
  latest: Map<string, { version: number; until: number }>;
  /** The last of the reads queued for an App Environment. */
  tails: Map<string, Promise<void>>;
  waiting: number;
}

interface Entry {
  /** Arrival time on the Detector's clock, in milliseconds. */
  at: number;
  /** The Event's own `ts` in milliseconds, for the Detection's `window_start` and `window_end`. */
  ts: number;
  /** `received_at` of the Event in milliseconds: where the database finds it (`wave.ts`). */
  received: number;
  /**
   * Counted once per window: for a throttle counted toward `credential-stuffing` its client and window (`onceKey`), for
   * `distributed-stuffing` the network prefix.
   */
  once?: string | undefined;
  /** The actor hash. */
  by: string | null;
  /** For `blocked-burst`: a copy of a signed request that no Detection tells of yet; its route and client. */
  copyOf?: string | undefined;
  /** For `failed-signin-burst`: a throttled login of a client that a login protection holds back (`heldBack`). */
  held?: boolean | undefined;
  /** An object that was new to the client and refused (`enumeration`): the route, as `walkedRoute` gives it. */
  walked?: string | undefined;
  /** The status of the answer. */
  status: number;
}

interface Window {
  organizationId: string;
  appId: string;
  environment: StoredEvent["environment"];
  rule: DetectionRule;
  /** The Canary counted, for `canary-touched`; null for every other rule. */
  canaryId: string | null;
  /** The Virtual patch the Event names, for `exploit-attempt`; null for every other rule. */
  patchId: string | null;
  /** The sign-in route counted, for `distributed-stuffing`; the route walked, for `enumeration`; else null. */
  route: string | null;
  /** The actor hash of the client counted, for `enumeration`; null without one, and for every other rule. */
  client: string | null;
  /**
   * The network prefix counted; null for `distributed-stuffing`, which counts many, and for an Event without one that
   * counts toward `exploit-attempt`.
   */
  ipPrefix: string | null;
  entries: Entry[];
  /**
   * For `distributed-stuffing`: nothing is counted before this time of arrival. For `enumeration`: nothing is asked.
   */
  quietUntil?: number;
  /** For `enumeration`: how long it asks nothing after the next question. */
  restMs?: number;
  /** For `credential-stuffing`: when its threshold was last reached, or a wave was last seen to go on. */
  reachedAt?: number;
}

type Group = Pick<Window, "canaryId" | "patchId" | "route" | "client" | "ipPrefix">;

const ENUMERATION = DETECTION_RULES.find((rule) => rule.key === "enumeration") as DetectionRule;
const REPLAYED = DETECTION_RULES.find((rule) => rule.key === "replayed-request") as DetectionRule;
const SCRAPING = DETECTION_RULES.find((rule) => rule.key === "scraping") as DetectionRule;
/** Clients that `scraping` counts at once, all Organizations together and for one. Most take less than a kilobyte. */
export const MAX_READERS = 50_000;
export const MAX_READERS_PER_ORG = 10_000;
/** Objects that it remembers of them, likewise. One takes about 30 bytes. */
const MAX_OBJECTS = 3_000_000;
const MAX_OBJECTS_PER_ORG = 1_000_000;
const HOUR_MS = 3_600_000;
/** After a Detection of `scraping`, or an answer that says none is due, how long its client is not asked about. */
const READING_REST_MS = 600_000;
/** The same after an error. */
const READING_RETRY_MS = 60_000;

/** Whether the counted Events reach the rule. */
function reached(rule: DetectionRule, entries: readonly Entry[]): boolean {
  if (rule.key !== "enumeration") return entries.length >= rule.threshold;
  return (
    entries.length >= ENUMERATION_REFUSED || entries.filter((entry) => entry.status === 403).length >= rule.threshold
  );
}

/** What an `enumeration` window holds at most: the newest. A count of this many reaches the rule in any case. */
const WALK_ENTRIES_MAX = ENUMERATION_REFUSED;
/** How long an `enumeration` window asks nothing after its first question; then twice as long each time. */
const WALK_REST_MS = 10_000;

/** The greatest part of the Events that is one client's new objects on one route, when it is at least half of them. */
function mostlyWalk(entries: readonly Entry[]): Entry[] | null {
  const parts = new Map<string, Entry[]>();
  for (const entry of entries) {
    if (entry.walked === undefined) continue;
    const key = JSON.stringify([entry.by, entry.walked]);
    const part = parts.get(key) ?? [];
    part.push(entry);
    parts.set(key, part);
  }
  const greatest = [...parts.values()].reduce<Entry[]>((most, part) => (part.length > most.length ? part : most), []);
  return greatest.length > 0 && greatest.length * 2 >= entries.length ? greatest : null;
}

export function createDetector(deps: DetectorDeps): Detector {
  const { db, bus, notifier } = deps;
  const now = deps.now ?? (() => new Date());
  const logger = redacting(deps.logger ?? consoleLogger);
  const maxKeys = deps.maxKeys ?? DEFAULT_MAX_KEYS;
  const maxKeysPerOrg = deps.maxKeysPerOrg ?? DEFAULT_MAX_KEYS_PER_ORG;
  const catalog = deps.patches ?? PATCH_CATALOG;

  const bounds = { inAll: maxKeys, perOrganization: maxKeysPerOrg };
  const windows = createWindows<Window>(bounds);
  /** Those of `enumeration`. */
  const walks = createWindows<Window>(bounds, { groupOf: (window) => window.ipPrefix });
  /**
   * The clients that `scraping` counts: ordinary visitors, so many. One that got little gives way before one that got
   * much, and whoever got nothing for an hour before both.
   */
  const readers = createWindows<Reader>(
    { inAll: deps.maxKeys ?? MAX_READERS, perOrganization: deps.maxKeysPerOrg ?? MAX_READERS_PER_ORG },
    {
      weigh: ({ objects, seenAt }) => (now().getTime() - seenAt > HOUR_MS ? 0 : objects.size),
      size: { of: ({ objects }) => objects.size, inAll: MAX_OBJECTS, perOrganization: MAX_OBJECTS_PER_ORG },
    },
  );
  const signUps = createSignUpTimes({ now, bounds, ask: askForSignUps, asking: waitFor });
  const copies = createCopyCounts({ now, bounds, tell: recordCopies });
  /** With a clock of the caller's nothing goes by itself, unless he says so. */
  const askEveryMs = deps.askEveryMs ?? (deps.now === undefined ? ASK_EVERY_MS : null);
  let ticking: NodeJS.Timeout | undefined;
  const writes = new Set<Promise<void>>();
  const isWalk = createWalkCheck();
  const usual = createUsualReads(db);
  let unsubscribe: (() => void) | undefined;

  const coverage = new Map<string, OrgCoverage>();
  let waiting = 0;

  /** SLO-05: the time from the triggering Event's receipt to now; a failed write is bad. */
  function observe(written: boolean, receivedAt: number): void {
    if (deps.slo === undefined || !Number.isFinite(receivedAt)) return;
    const ms = now().getTime() - receivedAt;
    deps.slo.record("SLO-05", written && ms <= DETECTION_GOOD_MS, ms);
  }

  /** The kind of error only: a message could quote a value from an Event. */
  const failed = (error: unknown) => {
    logger.warn(`detector failed ${error instanceof Error ? error.name : "error"}`);
  };

  /** `flush` waits for it. */
  function waitFor(promise: Promise<void>): void {
    writes.add(promise);
    void promise.finally(() => writes.delete(promise));
  }

  /** Runs `record`, and notes for SLO-05 whether what it had to tell was written. */
  function track(receivedAt: number, record: () => Promise<Recorded | null>): void {
    waitFor(
      record().then(
        (recorded) => {
          if (recorded !== null) observe(true, receivedAt);
        },
        (error: unknown) => {
          observe(false, receivedAt);
          failed(error);
        },
      ),
    );
  }

  /**
   * Records the objects that one client was refused on one route as a walk. `told` when a Detection of the last
   * `toldMs` says so already, null when they are no walk.
   */
  async function recordWalk(
    { organizationId, appId, environment, ipPrefix }: Window,
    part: readonly Entry[],
    detectedAt: Date,
    toldMs: number,
  ): Promise<Recorded | "told" | null> {
    const [first] = part;
    if (first?.walked === undefined || ipPrefix === null) return null;
    const walker: Walker = { appId, environment, ipPrefix, ipHash: first.by, route: first.walked };
    const own = part.map((entry) => entry.ts);
    const [from, to] = [new Date(Math.min(...own)), new Date(Math.max(...own))];
    // Batches may arrive here in another order than the API received them.
    const until = new Date(Math.max(...part.map((entry) => entry.received)));
    let told = false;
    const recorded = await recordAndAlert(db, notifier, organizationId, async (q) => {
      told = await walkIsTold(q, walker, detectedAt, toldMs);
      if (told || !(await isWalk(q, walker, from, to, until))) return null;
      return recordDetection(q, {
        organizationId,
        appId,
        environment,
        rule: ENUMERATION,
        ipPrefix,
        count: part.length,
        windowStart: from.toISOString(),
        windowEnd: to.toISOString(),
        detectedAt,
        walk: { route: walker.route },
      });
    });
    return told ? "told" : recorded;
  }

  /** An `enumeration` window at its threshold: asks, and lets it rest. */
  function askForWalk(window: Window, detectedAt: Date, receivedAt: number): void {
    const asked = window.entries;
    const ms = detectedAt.getTime();
    const restMs = window.restMs ?? WALK_REST_MS;
    window.quietUntil = ms + restMs;
    window.restMs = Math.min(restMs * 2, WAVE_QUIET_MS);
    track(receivedAt, async () => {
      const answer = await recordWalk(window, asked, detectedAt, WAVE_QUIET_MS);
      if (answer === null) return null;
      // Told: the next Detection is about what the client is refused from here on.
      const counted = new Set(asked);
      window.entries = window.entries.filter((entry) => !counted.has(entry));
      return answer === "told" ? null : answer;
    });
  }

  /** A `failed-signin-burst` of which `part` may be a walk: what is not part of one goes on counting. */
  function writeBurst(window: Window, part: readonly Entry[], detectedAt: Date, receivedAt: number): void {
    const entries = window.entries;
    const walked = new Set(part);
    const rest = entries.filter((entry) => !walked.has(entry));
    window.entries = rest;
    track(receivedAt, async () => {
      let answer: Recorded | "told" | null = null;
      try {
        answer = await recordWalk(window, part, detectedAt, ENUMERATION.window_s * 1_000);
      } catch (error) {
        // Not known: then it is told as it was before there was a rule for walks.
        failed(error);
      }
      if (answer !== null) return answer === "told" ? null : answer;
      const counted = new Set(rest);
      window.entries = window.entries.filter((entry) => !counted.has(entry));
      return record(window, entries, detectedAt);
    });
  }

  /** Counts an object that the app gave, and asks about the client when it got enough of them. */
  function countRead(event: StoredEvent, at: Date): void {
    const { ip_prefix: ipPrefix, ip_hash: ipHash } = event.actor;
    const { object_tag: tag } = event.request;
    if (ipPrefix === null || typeof ipHash !== "string" || tag === undefined || isCrawlerNetwork(ipPrefix)) return;
    const ms = at.getTime();
    const organizationId = event.organization_id;
    const reader = { appId: event.app_id, environment: event.environment, ipPrefix, ipHash, route: walkedRoute(event) };
    const key = JSON.stringify(Object.values(reader));
    const known: Reader = readers.get(organizationId, key) ?? {
      ...reader,
      objects: new Map(),
      slots: new Map(),
      newest: 0,
      seenAt: ms,
      needed: SCRAPING.threshold,
      neededUntil: 0,
      quietUntil: 0,
    };
    // By the time it happened: what a Shield could not send for hours arrives at once. A clock that runs ahead is not
    // believed.
    addRead(known, Math.min(Date.parse(event.ts), ms), tag);
    known.seenAt = ms;
    readers.set(organizationId, key, known);
    const { count } = readWithinHour(known);
    const written = usual.note(organizationId, known, count, at);
    if (written !== undefined) waitFor(written.catch(failed));
    const needed = ms < known.neededUntil ? known.needed : SCRAPING.threshold;
    if (ms < known.quietUntil || count < needed) return;
    // Nothing is asked while an answer is awaited.
    known.quietUntil = Number.POSITIVE_INFINITY;
    track(Date.parse(event.received_at), async () => {
      try {
        const recorded = await recordReading(organizationId, known, at);
        known.quietUntil = recorded === "wait" ? 0 : ms + READING_REST_MS;
        return recorded === "wait" ? null : recorded;
      } catch (error) {
        known.quietUntil = ms + READING_RETRY_MS;
        throw error;
      }
    });
  }

  /** `"wait"` when the client has to get more than it did: `needed` says how much. Null when it is not to be told of. */
  async function recordReading(organizationId: string, reader: Reader, at: Date): Promise<Recorded | "wait" | null> {
    reader.needed = Math.max(SCRAPING.threshold, await usual.needed(organizationId, reader, at));
    reader.neededUntil = at.getTime() + SHARED_MS;
    // With what came in the meantime.
    const read: SpanRead = readWithinHour(reader);
    if (read.count < reader.needed) return "wait";
    const recorded = await recordAndAlert(db, notifier, organizationId, async (q) => {
      if (await mayReadAll(q, reader.appId, reader.ipPrefix)) return null;
      if (read.count < READ_MAX && (await enoughToldOf(q, reader, at))) return null;
      return recordDetection(q, {
        organizationId,
        appId: reader.appId,
        environment: reader.environment,
        rule: SCRAPING,
        ipPrefix: reader.ipPrefix,
        count: read.count,
        windowStart: new Date(read.from).toISOString(),
        windowEnd: new Date(read.to).toISOString(),
        detectedAt: at,
        walk: { route: reader.route },
      });
    });
    // The next Detection is about what it gets from here on.
    if (recorded !== null) forgetReads(reader);
    return recorded;
  }

  /** Asks who made accounts on a route, and records it. True when there is more to tell, or nobody knows. */
  async function askForSignUps(organizationId: string, signUp: SignUpRoute, at: Date, due: number): Promise<boolean> {
    const { appId, environment, route } = signUp;
    let more = false;
    try {
      const recorded = await recordAllAndAlert(db, notifier, organizationId, async (q) => {
        const { networks, many, others } = await findSignUps(q, signUp, at);
        more = others;
        const detection = { organizationId, appId, environment, rule: FAKE_ACCOUNTS, detectedAt: at };
        const all: Recorded[] = [];
        for (const { ipPrefix, accounts, from, to } of networks) {
          const span = { count: accounts, windowStart: from.toISOString(), windowEnd: to.toISOString() };
          all.push(await recordDetection(q, { ...detection, ...span, ipPrefix, walk: { route } }));
        }
        if (many !== null) {
          const { accounts, from, to } = many;
          const span = { count: accounts, windowStart: from.toISOString(), windowEnd: to.toISOString() };
          const wave = { route, networks: many.networks };
          all.push(await recordDetection(q, { ...detection, ...span, ipPrefix: null, wave, severity: "high" }));
        }
        return all;
      });
      for (const _ of recorded) observe(true, due);
      return more;
    } catch (error) {
      // No Detection failed as far as anybody knows. One that the next question finds counts as late from `due` on.
      failed(error);
      return true;
    }
  }

  /**
   * Records what `copies` tells of one route. After an Incident was resolved, copies from before open no other one, nor does
   * a client that only went on: one of them has to reach the threshold anew.
   */
  function recordCopies(
    organizationId: string,
    { appId, environment, route }: CopyRoute,
    told: readonly Tally[],
    detectedAt: Date,
    due: number,
  ): Promise<boolean> {
    const detection = { organizationId, appId, environment, rule: REPLAYED, detectedAt, replay: { route } };
    const written = recordAllAndAlert(db, notifier, organizationId, async (q) => {
      const resolved = (await replaysResolvedAt(q, { appId, environment, route }))?.getTime() ?? null;
      const later = resolved === null ? told : told.filter(({ lastAt }) => lastAt > resolved);
      const anew = later.some(
        ({ reachedFrom }) => resolved === null || (reachedFrom !== null && reachedFrom > resolved),
      );
      const all: Recorded[] = [];
      if (!anew) return all;
      for (const { ipPrefix, count, from, to } of later) {
        const span = { windowStart: new Date(from).toISOString(), windowEnd: new Date(to).toISOString() };
        all.push(await recordDetection(q, { ...detection, ...span, ipPrefix, count }));
      }
      return all;
    }).then(
      (recorded) => {
        for (const _ of recorded) observe(true, due);
        return true;
      },
      (error: unknown) => {
        observe(false, due);
        failed(error);
        return false;
      },
    );
    waitFor(written.then(() => {}));
    return written;
  }

  async function record(window: Window, entries: readonly Entry[], detectedAt: Date): Promise<Recorded | null> {
    const times = entries.map((entry) => entry.ts);
    const { organizationId, appId, environment, canaryId, patchId, route } = window;
    // Shared with the Clone Beacon: retry once on a unique violation (join the Incident another writer opened),
    // alert only a new Incident. A second failure is logged and the Detection dropped.
    return recordAndAlert(db, notifier, organizationId, async (q) => {
      let canary: { id: string; buildId: string } | undefined;
      if (canaryId !== null) {
        const buildId = await findCanaryBuild(q, { organizationId, appId, environment }, canaryId);
        // Unknown, or another Organization's, App's or Environment's: not this App's Canary.
        if (buildId === null) return null;
        canary = { id: canaryId, buildId };
      }
      let exploit: { advisoryId: string } | undefined;
      if (patchId !== null) {
        const advisoryId = await exploitAdvisory(q, catalog, { appId, environment }, patchId);
        // A patch id the catalog does not know: stored with its Event, but no Incident.
        if (advisoryId === null) return null;
        exploit = { advisoryId };
      }
      if (route !== null) {
        // As long as it took to see so many networks; at least as long as Shield's batches hide.
        const received = entries.map((entry) => entry.received);
        // Batches may arrive here in another order than the API received them.
        const until = Math.max(...received);
        const spanMs = Math.max(until - Math.min(...received), WAVE_SPAN_MIN_MS);
        const wave = await findWave(q, { appId, environment, route }, new Date(until), spanMs, window.rule);
        if (wave === null) return null;
        return recordDetection(q, {
          organizationId,
          appId,
          environment,
          rule: window.rule,
          ipPrefix: null,
          count: wave.refused,
          windowStart: wave.from.toISOString(),
          windowEnd: wave.to.toISOString(),
          detectedAt,
          wave: { route, networks: wave.networks },
        });
      }
      return recordDetection(q, {
        organizationId,
        appId,
        environment,
        rule: window.rule,
        ipPrefix: window.ipPrefix,
        count: entries.length,
        windowStart: new Date(Math.min(...times)).toISOString(),
        windowEnd: new Date(Math.max(...times)).toISOString(),
        detectedAt,
        canary,
        exploit,
      });
    });
  }

  /** The Organization's coverage, marked as used; made when there is none. */
  function coverageOfOrg(organizationId: string): OrgCoverage {
    const state = coverage.get(organizationId) ?? {
      versions: new Map(),
      weight: 0,
      latest: new Map(),
      tails: new Map(),
      waiting: 0,
    };
    coverage.delete(organizationId);
    coverage.set(organizationId, state);
    if (coverage.size > COVERAGE_ORGS) {
      // The least recently used Organization that nothing waits for; its coverage is read again when needed.
      for (const [candidate, held] of coverage) {
        if (held.waiting > 0 || candidate === organizationId) continue;
        coverage.delete(candidate);
        break;
      }
    }
    return state;
  }

  const appKey = (event: StoredEvent) => JSON.stringify([event.app_id, event.environment]);
  const versionKey = (event: StoredEvent) =>
    JSON.stringify([event.app_id, event.environment, event.decision.policy_version]);

  const NOT_COVERED: LegacyCoverage = { covered: false, limitRule: false };
  const judged = (rules: Coverage, event: StoredEvent): LegacyCoverage => ({
    covered: covers(rules, event.request.method, event.request.route),
    limitRule: namesRule(rules, event.decision.rule_id),
  });

  /** What the coverage guess says of the Event, from what is kept; undefined when it takes a read. */
  function knownCoverage(state: OrgCoverage, event: StoredEvent, ms: number): LegacyCoverage | undefined {
    const latest = state.latest.get(appKey(event));
    // Never published, as far as a recent read knows: not covered, and not worth a read.
    if (latest !== undefined && latest.until > ms && event.decision.policy_version > latest.version) {
      return NOT_COVERED;
    }
    const key = versionKey(event);
    const rules = state.versions.get(key);
    if (rules === undefined) return undefined;
    state.versions.delete(key);
    state.versions.set(key, rules);
    return judged(rules, event);
  }

  const weightOf = (rules: Coverage) => Math.max(1, rules.length);

  /** Keeps a version's login protections, dropping the least recently used versions over the weight. */
  function keep(state: OrgCoverage, key: string, rules: Coverage): void {
    const previous = state.versions.get(key);
    if (previous !== undefined) state.weight -= weightOf(previous);
    state.versions.delete(key);
    state.versions.set(key, rules);
    state.weight += weightOf(rules);
    for (const [oldest, held] of state.versions) {
      if (state.weight <= COVERAGE_VERSIONS_PER_ORG || oldest === key) break;
      state.versions.delete(oldest);
      state.weight -= weightOf(held);
    }
  }

  /** Drops the least recently used entries over `max`. */
  function trim(map: Map<string, unknown>, max: number): void {
    while (map.size > max) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) return;
      map.delete(oldest);
    }
  }

  /**
   * Reads, in the Event's Organization, the latest published version of its App Environment and, when the version
   * the Event names is not above it, that version's Rules; keeps both. Returns whether a limit Rule covers the
   * Event's route.
   */
  async function readCoverage(state: OrgCoverage, event: StoredEvent, ms: number): Promise<LegacyCoverage> {
    const target = { organizationId: event.organization_id, appId: event.app_id, environment: event.environment };
    const version = event.decision.policy_version;
    const read = await db.tx({ organizationId: target.organizationId }, async (q) => {
      const latest = await currentVersion(q, target);
      return { latest, rules: version > latest ? null : await findPolicyRules(q, target, version) };
    });
    const app = appKey(event);
    state.latest.delete(app);
    state.latest.set(app, { version: read.latest, until: ms + LATEST_VERSION_MS });
    trim(state.latest, COVERAGE_APPS_PER_ORG);
    if (read.rules === null) return NOT_COVERED;
    const rules = limitCoverage(read.rules);
    keep(state, versionKey(event), rules);
    return judged(rules, event);
  }

  /** Counts an Event as it arrives. One that waits for its Policy counts toward the coverage rules afterwards. */
  function receive(event: StoredEvent): void {
    const at = now();
    if (!needsCoverage(event) || event.actor.ip_prefix === null || event.decision.policy_version === 0) {
      count(event, matchingRules(event), at);
      return;
    }
    const ms = at.getTime();
    const state = coverageOfOrg(event.organization_id);
    const known = knownCoverage(state, event, ms);
    if (known !== undefined || state.waiting >= COVERAGE_WAITING_PER_ORG || waiting >= COVERAGE_WAITING_MAX) {
      // Over a bound the Event does not wait: it is judged not covered.
      const legacy = known ?? NOT_COVERED;
      count(event, matchingRules(event, legacy), at, legacy);
      return;
    }
    count(
      event,
      matchingRules(event).filter((rule) => !dependsOnCoverage(rule)),
      at,
    );
    state.waiting++;
    waiting++;
    // After the reads already queued for this App Environment: what they bring may answer this Event as well.
    const app = appKey(event);
    const counted: Promise<void> = (state.tails.get(app) ?? Promise.resolve())
      .then(() => knownCoverage(state, event, ms) ?? readCoverage(state, event, ms))
      .catch((error: unknown) => {
        failed(error);
        return NOT_COVERED;
      })
      .then((legacy) => {
        // Stopped meanwhile: nothing is counted any more.
        if (unsubscribe === undefined) return;
        count(event, matchingRules(event, legacy).filter(dependsOnCoverage), at, legacy);
      })
      .catch(failed)
      .finally(() => {
        state.waiting--;
        waiting--;
        writes.delete(counted);
        if (state.tails.get(app) === counted) state.tails.delete(app);
      });
    state.tails.set(app, counted);
    writes.add(counted);
  }

  /**
   * Adds the Event, arrived at `at`, to the windows of `matching` (rules it counts toward). `legacy` is what the
   * coverage guess said of it, for an older Shield's Event.
   */
  function count(
    event: StoredEvent,
    matching: readonly DetectionRule[],
    at: Date,
    legacy: LegacyCoverage = NOT_COVERED,
  ): void {
    const ipPrefix = event.actor.ip_prefix;
    if (matching.includes(SCRAPING)) countRead(event, at);
    if (matching.includes(FAKE_ACCOUNTS)) {
      const signUp = { appId: event.app_id, environment: event.environment, route: walkedRoute(event) };
      signUps.heard(event.organization_id, signUp, at);
    }
    const copied =
      matching.includes(REPLAYED) &&
      copies.heard(
        event.organization_id,
        { appId: event.app_id, environment: event.environment, route: walkedRoute(event) },
        {
          ipPrefix,
          client: event.actor.ip_hash ?? null,
          ts: Date.parse(event.ts),
          receivedAt: Date.parse(event.received_at),
          alone: tellsAlone(event),
        },
        at,
      );
    // Without a prefix only `exploit-attempt` counts: its Incident is grouped by advisory, not by network.
    const rules = matching.filter(
      (rule) =>
        rule !== SCRAPING &&
        rule !== FAKE_ACCOUNTS &&
        rule !== REPLAYED &&
        !(copied && rule.key === "blocked-burst") &&
        (ipPrefix !== null || rule.key === "exploit-attempt"),
    );
    if (rules.length === 0 && !copied) return;
    const walked = rules.includes(ENUMERATION) ? walkedRoute(event) : undefined;
    const ms = at.getTime();
    const by = event.actor.ip_hash ?? null;
    const none: Group = { canaryId: null, patchId: null, route: null, client: null, ipPrefix };
    const counted = rules.flatMap((rule): (Group & { rule: DetectionRule })[] => {
      if (rule.key === "canary-touched") return touchedCanaries(event).map((canaryId) => ({ ...none, rule, canaryId }));
      if (rule.key === "exploit-attempt") return [{ ...none, rule, patchId: event.decision.patch_id ?? null }];
      if (rule.key === "distributed-stuffing") return [{ ...none, rule, route: signInRoute(event), ipPrefix: null }];
      if (walked !== undefined && rule === ENUMERATION) return [{ ...none, rule, route: walked, client: by }];
      return [{ ...none, rule }];
    });
    const keyOf = (rule: DetectionRuleKey, group: Group) =>
      JSON.stringify([
        event.organization_id,
        event.app_id,
        event.environment,
        rule,
        group.canaryId,
        group.patchId,
        group.ipPrefix,
        group.route,
        group.client,
      ]);
    const organizationId = event.organization_id;
    const copyOf = matching.includes(REPLAYED) ? JSON.stringify([walkedRoute(event), by]) : undefined;
    if (copied) {
      // The first copies of its client counted there, as long as nothing was told of them.
      const burst = windows.get(organizationId, keyOf("blocked-burst", none));
      if (burst !== undefined) burst.entries = burst.entries.filter((entry) => entry.copyOf !== copyOf);
    }
    // What `credential-stuffing` knows of the network, before it counts this Event.
    const stuffing = windows.get(organizationId, keyOf("credential-stuffing", none));
    const client = stuffingKind(event, legacy) === "throttle" ? onceKey(event, STUFFING_WINDOW_S) : undefined;
    // The clients that were throttled in the last window.
    const throttled = (stuffing?.entries ?? []).filter(
      (entry) => entry.once !== undefined && entry.at > ms - STUFFING_WINDOW_S * 1_000,
    );
    const waveOn = stuffing?.reachedAt !== undefined && ms < stuffing.reachedAt + WAVE_COVERS_MS;
    // Two clients that go on are still the wave: in monitor mode none gets back under its limit, so that few clients would
    // not reach the threshold a second time. One alone is what the burst is for.
    if (waveOn && client !== undefined && throttled.some((entry) => entry.by !== by)) stuffing.reachedAt = ms;
    for (const { rule, ...group } of counted) {
      const held = rule.key === "failed-signin-burst" && client !== undefined;
      // A client's first throttle in its window is that rule's, and so is a wave.
      if (held && (waveOn || !throttled.some((entry) => entry.once === client))) continue;
      const key = keyOf(rule.key, group);
      const store = rule === ENUMERATION ? walks : windows;
      const window: Window = store.get(organizationId, key) ?? {
        organizationId: event.organization_id,
        appId: event.app_id,
        environment: event.environment,
        rule,
        ...group,
        entries: [],
      };
      const horizon = ms - rule.window_s * 1_000;
      window.entries = window.entries.filter((entry) => entry.at > horizon);
      // A throttle of a login protection counts once per client per window (D-064).
      let once: string | undefined;
      if (rule.key === "distributed-stuffing") once = ipPrefix ?? undefined;
      else if (rule.key === "credential-stuffing") once = client;
      // A quiet window counts nothing (one of `enumeration` counts and asks nothing), but stays the newest: an attack
      // that fills the memory would push it out.
      const quiet = window.quietUntil !== undefined && ms < window.quietUntil;
      const counts = !quiet || rule === ENUMERATION;
      if (rule.key === "distributed-stuffing") {
        // A network counts from its last refusal on.
        window.entries = window.entries.filter((entry) => entry.once !== once);
      }
      if (counts && (once === undefined || !window.entries.some((entry) => entry.once === once))) {
        const [ts, received] = [Date.parse(event.ts), Date.parse(event.received_at)];
        // The window's own text: each Event brings another copy.
        const from = rule === ENUMERATION ? { by: window.client, walked: window.route ?? undefined } : { by, walked };
        window.entries.push({ at: ms, ts, received, once, held, ...from, status: event.request.status, copyOf });
      }
      if (rule === ENUMERATION) {
        window.entries = window.entries.slice(-WALK_ENTRIES_MAX);
        if (!quiet && reached(rule, window.entries)) askForWalk(window, at, Date.parse(event.received_at));
      } else if (reached(rule, window.entries)) {
        // One Detection per crossing: the window starts again from nothing.
        const entries = window.entries;
        const part = rule.key === "failed-signin-burst" ? mostlyWalk(entries) : null;
        const receivedAt = Date.parse(event.received_at);
        if (part !== null) writeBurst(window, part, at, receivedAt);
        else {
          window.entries = [];
          track(receivedAt, () => record(window, entries, at));
        }
        if (rule.key === "distributed-stuffing") window.quietUntil = ms + WAVE_QUIET_MS;
        else if (rule.key === "credential-stuffing") {
          window.reachedAt = ms;
          // What its clients repeated so far is part of the wave.
          const burst = windows.get(organizationId, keyOf("failed-signin-burst", none));
          if (burst !== undefined) burst.entries = burst.entries.filter((entry) => entry.held !== true);
        } else if (window.entries.length === 0) {
          store.remove(organizationId, key);
          continue;
        }
      }
      store.set(organizationId, key, window);
    }
  }

  return {
    start() {
      unsubscribe ??= bus.subscribeAll((event) => {
        try {
          if (deps.isSystemOrganization?.(event.organization_id) === true) return;
          receive(event);
        } catch (error) {
          failed(error);
        }
      });
      if (askEveryMs !== null) {
        ticking ??= setInterval(() => {
          signUps.askDue();
          copies.tellDue();
        }, askEveryMs).unref();
      }
      return () => {
        clearInterval(ticking);
        ticking = undefined;
        unsubscribe?.();
        unsubscribe = undefined;
        windows.clear();
        walks.clear();
        readers.clear();
        signUps.clear();
        // What came in the last minute is told, not lost: whoever stops the Detector waits for `flush`.
        copies.tellAll();
        copies.clear();
        for (const written of usual.end()) waitFor(written.catch(failed));
        coverage.clear();
      };
    },

    async flush() {
      signUps.askDue();
      copies.tellDue();
      while (writes.size > 0) await Promise.allSettled([...writes]);
    },

    trackedKeys: () => windows.size() + walks.size() + readers.size() + signUps.size() + copies.size(),

    forget(organizationId) {
      windows.forget(organizationId);
      walks.forget(organizationId);
      readers.forget(organizationId);
      signUps.forget(organizationId);
      copies.forget(organizationId);
      usual.forget(organizationId);
      if ((coverage.get(organizationId)?.waiting ?? 0) === 0) coverage.delete(organizationId);
    },
    waitingEvents: () => waiting,

    policyPublished(policy) {
      const state = coverageOfOrg(policy.organizationId);
      const app = JSON.stringify([policy.appId, policy.environment]);
      const ms = now().getTime();
      const believed = state.latest.get(app);
      // A publish that committed later may be told earlier: the higher version stands.
      const version =
        believed !== undefined && believed.until > ms ? Math.max(believed.version, policy.version) : policy.version;
      state.latest.delete(app);
      state.latest.set(app, { version, until: ms + LATEST_VERSION_MS });
      trim(state.latest, COVERAGE_APPS_PER_ORG);
    },
  };
}
