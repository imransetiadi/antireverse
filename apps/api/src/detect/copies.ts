import { DETECTION_RULES, type DetectionRule, type StoredEvent } from "@antireverse/protocol";
import { WAVE_QUIET_MS } from "./wave.ts";
import { createWindows } from "./windows.ts";

// `replayed-request` (slice 41, D-295): who sends copies of signed requests on a route, and when it is told.
//
// A client is told of from its third copy within the hour on, or from one that is enough alone (`tellsAlone`), and then
// with each further copy until it sent none for five minutes. The first Detection of a route is recorded at once. Then the
// route rests for a minute, what comes meanwhile is counted per network, and the Detector's clock tells it when the minute
// is over: a signature lives for 60 seconds, so that often no later copy comes to do it. At most ten networks have a
// Detection of their own each time, those that sent the most; one without a network stands for all others. So a route
// stores a dozen a minute, however many clients send copies: where the App's own code sends its headers again, all do.

const RULE = DETECTION_RULES.find((rule) => rule.key === "replayed-request") as DetectionRule;
/** A client that was told of is told of again with its next copy, unless it was quiet for so long. */
const GOES_ON_MS = 5 * 60_000;
/** Networks with a Detection of their own, each time. */
export const NETWORKS_TOLD = 10;
/** Networks counted apart while a route rests; all further ones together. */
const NETWORKS_KEPT = 100;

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
}

interface Client {
  ipPrefix: string | null;
  /** The copies that are not told of yet: too few. Their arrival and the Event's own time. */
  few: { at: number; ts: number }[];
  /** The arrival of the last copy that was told of. */
  toldAt: number | null;
}

interface Route {
  of: CopyRoute;
  /** What the next Detections tell. */
  networks: Map<string | null, Tally>;
  others: Tally | null;
  restUntil: number;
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

const joined = (a: Tally | null, b: Tally): Tally =>
  a === null
    ? { ...b, ipPrefix: null }
    : { ipPrefix: null, count: a.count + b.count, from: Math.min(a.from, b.from), to: Math.max(a.to, b.to) };

export function createCopyCounts(deps: {
  now: () => Date;
  bounds: { inAll: number; perOrganization: number };
  /** Records a Detection for each; `due`: since when it could. */
  tell: (organizationId: string, of: CopyRoute, told: readonly Tally[], at: Date, due: number) => void;
}): CopyCounts {
  const clients = createWindows<Client>(deps.bounds, { groupOf: ({ ipPrefix }) => ipPrefix });
  const routes = createWindows<Route>(deps.bounds);

  function tell(organizationId: string, route: Route, at: Date, due: number): void {
    const most = [...route.networks.values()].sort((a, b) => b.count - a.count);
    const others = most.slice(NETWORKS_TOLD).reduce(joined, route.others);
    route.networks = new Map();
    route.others = null;
    route.restUntil = at.getTime() + WAVE_QUIET_MS;
    deps.tell(
      organizationId,
      route.of,
      [...most.slice(0, NETWORKS_TOLD), ...(others === null ? [] : [others])],
      at,
      due,
    );
  }

  function add(route: Route, ipPrefix: string | null, ts: number): void {
    const one: Tally = { ipPrefix, count: 1, from: ts, to: ts };
    const known = route.networks.get(ipPrefix);
    if (known !== undefined) route.networks.set(ipPrefix, { ...joined(known, one), ipPrefix });
    else if (route.networks.size < NETWORKS_KEPT) route.networks.set(ipPrefix, one);
    else route.others = joined(route.others, one);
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
      const few = (known?.few ?? []).filter((copy) => copy.at > ms - RULE.window_s * 1_000);
      few.push({ at: ms, ts });
      const goesOn = known !== undefined && known.toldAt !== null && known.toldAt > ms - GOES_ON_MS;
      const told = alone || goesOn || few.length >= RULE.threshold;
      clients.set(organizationId, key, { ipPrefix, few: told ? [] : few, toldAt: told ? ms : null });
      if (!told) return false;
      const routeKey = JSON.stringify(own);
      const route: Route = routes.get(organizationId, routeKey) ?? {
        of,
        networks: new Map(),
        others: null,
        restUntil: 0,
      };
      for (const copy of few) add(route, ipPrefix, copy.ts);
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
