import { DETECTION_RULES, type DetectionRule, type StoredEvent } from "@antireverse/protocol";
import { WAVE_QUIET_MS } from "./wave.ts";
import { createWindows } from "./windows.ts";

// `replayed-request` (slice 41, D-295): who sends copies of signed requests on a route, and when it is told.
//
// A client is told of from its third copy within the hour on, or from one that is enough alone (`tellsAlone`), and then
// with each further copy until it sent none for five minutes. The first Detection of a route is recorded at once. Then the
// route rests for a minute, what comes meanwhile is counted per network, and the Detector's clock tells it when the minute
// is over: a signature lives for 60 seconds, so that often no later copy comes to do it. At most ten networks have a
// Detection of their own each time, those that sent the most (of over a hundred, roughly); one without a network stands for
// all others. So a route stores a dozen a minute, however many clients send copies: where the App's own code sends its
// headers again, all do.

const RULE = DETECTION_RULES.find((rule) => rule.key === "replayed-request") as DetectionRule;
/** A client that was told of is told of again with its next copy, unless it was quiet for so long. */
const GOES_ON_MS = 5 * 60_000;
/** Networks with a Detection of their own, each time. */
export const NETWORKS_TOLD = 10;
/** Networks counted apart while a route rests. A further one takes the place of the smallest, which joins all others. */
const NETWORKS_KEPT = 100;
/** How often in a row what could not be written is told again: the App may be gone. */
const RETRIES = 3;

export interface CopyRoute {
  appId: string;
  environment: StoredEvent["environment"];
  route: string;
}

export interface HeardCopy {
  /** The network prefix; null when Shield did not know the address. */
  ipPrefix: string | null;
  /** The actor hash; null without one. */
  client: string | null;
  /** The Event's own time, and when it was received; in milliseconds. */
  ts: number;
  receivedAt: number;
  /** It is enough to tell of alone. */
  alone: boolean;
}

/** Copies of one network, or without one those of all others. */
export interface Tally {
  ipPrefix: string | null;
  count: number;
  /** The time of the first and of the last, in milliseconds. */
  from: number;
  to: number;
  /** The arrival of the last. */
  lastAt: number;
  /**
   * The arrival of the first of the copies that last reached the threshold; null when a client only went on. An Incident
   * that was resolved is followed by another one only when they all came later.
   */
  reachedFrom: number | null;
}

interface Client {
  ipPrefix: string | null;
  /** The copies since it last reached the threshold: their arrival, the Event's own time, and whether they are told of. */
  few: { at: number; ts: number; told: boolean }[];
  /** The arrival of the last copy that was told of. */
  toldAt: number | null;
}

interface Route {
  of: CopyRoute;
  /** What the next Detections tell. */
  networks: Map<string | null, Tally>;
  others: Tally | null;
  restUntil: number;
  /** Writes that failed in a row. */
  failed: number;
}

export interface CopyCounts {
  /** A copy that counts arrived. True when a Detection tells of it, now or when the route has rested. */
  heard(organizationId: string, of: CopyRoute, copy: HeardCopy, at: Date): boolean;
  /** Tells what the routes that have rested hold. */
  tellDue(): void;
  /** Tells all there is: the Detector stops. */
  tellAll(): void;
  forget(organizationId: string): void;
  clear(): void;
  size(): number;
}

/** Both together, under the name of the second. */
const joined = (a: Tally, b: Tally): Tally => ({
  ipPrefix: b.ipPrefix,
  count: a.count + b.count,
  from: Math.min(a.from, b.from),
  to: Math.max(a.to, b.to),
  lastAt: Math.max(a.lastAt, b.lastAt),
  reachedFrom:
    a.reachedFrom === null || b.reachedFrom === null
      ? (a.reachedFrom ?? b.reachedFrom)
      : Math.max(a.reachedFrom, b.reachedFrom),
});
/** One more among all others. */
const amongOthers = (others: Tally | null, one: Tally): Tally => {
  const nameless = { ...one, ipPrefix: null };
  return others === null ? nameless : joined(others, nameless);
};

export function createCopyCounts(deps: {
  now: () => Date;
  bounds: { inAll: number; perOrganization: number };
  /** Records a Detection for each; `due`: since when it could. False when that failed. Never rejects. */
  tell: (organizationId: string, of: CopyRoute, told: readonly Tally[], at: Date, due: number) => Promise<boolean>;
}): CopyCounts {
  const clients = createWindows<Client>(deps.bounds, { groupOf: ({ ipPrefix }) => ipPrefix });
  const routes = createWindows<Route>(deps.bounds);

  function tell(organizationId: string, route: Route, at: Date, due: number): void {
    const most = [...route.networks.values()].sort((a, b) => b.count - a.count);
    const others = most.slice(NETWORKS_TOLD).reduce(amongOthers, route.others);
    const told = [...most.slice(0, NETWORKS_TOLD), ...(others === null ? [] : [others])];
    route.networks = new Map();
    route.others = null;
    route.restUntil = at.getTime() + WAVE_QUIET_MS;
    void deps.tell(organizationId, route.of, told, at, due).then((written) => {
      route.failed = written ? 0 : route.failed + 1;
      if (written || route.failed > RETRIES) return;
      for (const tally of told) hold(route, tally);
    });
  }

  function hold(route: Route, one: Tally): void {
    const { networks } = route;
    const known = networks.get(one.ipPrefix);
    if (known === undefined && networks.size >= NETWORKS_KEPT) {
      let smallest: Tally | undefined;
      for (const tally of networks.values())
        if (smallest === undefined || tally.count < smallest.count) smallest = tally;
      if (smallest !== undefined) {
        networks.delete(smallest.ipPrefix);
        route.others = amongOthers(route.others, smallest);
      }
    }
    networks.set(one.ipPrefix, known === undefined ? one : joined(known, one));
  }

  function tellWhere(rested: (route: Route, ms: number) => boolean): void {
    if (routes.size() === 0) return;
    const at = deps.now();
    const ms = at.getTime();
    for (const organizationId of routes.organizations()) {
      for (const route of routes.of(organizationId)) {
        // No route rests for longer: the system's clock was set back.
        if (route.restUntil > ms + WAVE_QUIET_MS) route.restUntil = ms;
        if (route.networks.size > 0 && rested(route, ms))
          tell(organizationId, route, at, Math.min(route.restUntil, ms));
      }
      routes.drop(organizationId, (route) => route.networks.size === 0 && route.restUntil <= ms);
    }
  }

  return {
    heard(organizationId, of, { ipPrefix, client, ts, receivedAt, alone }, at) {
      const ms = at.getTime();
      const own = [of.appId, of.environment, of.route];
      const key = JSON.stringify([...own, ipPrefix, client]);
      const known = clients.get(organizationId, key);
      // A copy or a Detection of a time that is still to come is of before the system's clock was set back.
      const within = (then: number, span: number) => Math.abs(ms - then) < span;
      const goesOn = known !== undefined && known.toldAt !== null && within(known.toldAt, GOES_ON_MS);
      const few = (known?.few ?? []).filter((copy) => within(copy.at, RULE.window_s * 1_000) && (goesOn || !copy.told));
      few.push({ at: ms, ts, told: false });
      const reached = alone || few.length >= RULE.threshold;
      const told = reached || goesOn;
      const untold = few.filter((copy) => !copy.told);
      const left = reached ? [] : few.map((copy) => (told ? { ...copy, told } : copy));
      clients.set(organizationId, key, { ipPrefix, few: left, toldAt: told ? ms : null });
      if (!told) return false;
      const routeKey = JSON.stringify(own);
      const route: Route = routes.get(organizationId, routeKey) ?? {
        of,
        networks: new Map(),
        others: null,
        restUntil: 0,
        failed: 0,
      };
      const reachedFrom = !reached ? null : alone ? ms : Math.min(...few.map((copy) => copy.at));
      for (const copy of untold)
        hold(route, { ipPrefix, count: 1, from: copy.ts, to: copy.ts, lastAt: copy.at, reachedFrom });
      routes.set(organizationId, routeKey, route);
      if (route.restUntil <= ms) tell(organizationId, route, at, receivedAt);
      return true;
    },
    tellDue: () => tellWhere(({ restUntil }, ms) => restUntil <= ms),
    tellAll: () => tellWhere(() => true),
    forget(organizationId) {
      clients.forget(organizationId);
      routes.forget(organizationId);
    },
    clear() {
      clients.clear();
      routes.clear();
    },
    size: () => clients.size() + routes.size(),
  };
}
