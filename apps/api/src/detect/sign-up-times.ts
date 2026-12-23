import { JUDGED_AFTER_MS, type SignUpRoute } from "./sign-ups.ts";
import { WAVE_QUIET_MS } from "./wave.ts";
import { createWindows } from "./windows.ts";

// `fake-accounts` (slice 40, D-294): when to ask who made accounts on a route. Every number is read from the stored
// Events (`sign-ups.ts`), so that a second process changes nothing; here is only the time of the next question. A restart
// loses that: the next account of the route asks again, and all of the hour are counted.
//
// The first account of a route asks at once. Then the route rests for 10 seconds, and twice as long after each further
// question, up to a minute; once nothing was asked for a minute it begins anew. And one question follows when the last
// account can be judged, though nobody comes any more. The routes of one Organization are asked about one after the other.

/** How long a route rests after its first question. */
const REST_MS = 10_000;
/** What was made longer ago is not asked about. */
const HOUR_MS = 3_600_000;

interface Times {
  signUp: SignUpRoute;
  /** The arrival of the first account that no question was about; null when there is none. */
  freshAt: number | null;
  /** When the last account can be judged; null when a question was asked since. */
  judgeAt: number | null;
  /** The arrival of the last account. */
  lastAt: number;
  /** Nothing is asked before this time. */
  quietUntil: number;
  /** How long nothing is asked after the next question. */
  restMs: number;
  /** When it was time for a question that failed, or that had no room for all there was to tell. */
  lateSince: number | null;
}

export interface SignUpTimes {
  /** An account was made on the route. */
  heard(organizationId: string, signUp: SignUpRoute, at: Date): void;
  /** Asks about every route whose time has come. */
  askDue(): void;
  forget(organizationId: string): void;
  clear(): void;
  size(): number;
}

/** When the route is next to be asked about; never when nothing is to be asked. */
function dueAt({ freshAt, judgeAt, quietUntil }: Times): number {
  return Math.max(quietUntil, Math.min(freshAt ?? Number.POSITIVE_INFINITY, judgeAt ?? Number.POSITIVE_INFINITY));
}

export function createSignUpTimes(deps: {
  now: () => Date;
  bounds: { inAll: number; perOrganization: number };
  /** Asks, and records what there is to tell; `due`: since when it could. True when another question is needed for it. */
  ask: (organizationId: string, signUp: SignUpRoute, at: Date, due: number) => Promise<boolean>;
  /** Told of the questions of an Organization, which go on until nothing is due. Never rejects. */
  asking: (questions: Promise<void>) => void;
}): SignUpTimes {
  const { now, ask } = deps;
  const routes = createWindows<Times>(deps.bounds);
  /** The Organizations that a question runs for. */
  const busy = new Set<string>();

  const nextOf = (organizationId: string, ms: number) =>
    routes.of(organizationId).find((times) => {
      // No route rests for longer: the system's clock was set back.
      if (times.quietUntil > ms + WAVE_QUIET_MS) {
        times.quietUntil = ms;
        times.restMs = REST_MS;
        times.freshAt &&= Math.min(times.freshAt, ms);
      }
      return dueAt(times) <= ms;
    });

  async function askAll(organizationId: string): Promise<void> {
    for (;;) {
      const at = now();
      const ms = at.getTime();
      const times = nextOf(organizationId, ms);
      if (times === undefined) return;
      const due = times.lateSince ?? dueAt(times);
      times.lateSince = null;
      times.quietUntil = ms + times.restMs;
      times.restMs = Math.min(times.restMs * 2, WAVE_QUIET_MS);
      times.freshAt = null;
      if (times.judgeAt !== null && times.judgeAt <= ms) times.judgeAt = null;
      if ((await ask(organizationId, times.signUp, at, due)) && ms < times.lastAt + HOUR_MS) {
        times.freshAt ??= ms;
        times.lateSince = due;
      }
    }
  }

  function start(organizationId: string): void {
    if (busy.has(organizationId)) return;
    busy.add(organizationId);
    deps.asking(askAll(organizationId).finally(() => busy.delete(organizationId)));
  }

  return {
    heard(organizationId, signUp, at) {
      const ms = at.getTime();
      const key = JSON.stringify([signUp.appId, signUp.environment, signUp.route]);
      const times: Times = routes.get(organizationId, key) ?? {
        signUp,
        freshAt: null,
        judgeAt: null,
        lastAt: ms,
        quietUntil: 0,
        restMs: REST_MS,
        lateSince: null,
      };
      times.freshAt ??= ms;
      times.judgeAt = ms + JUDGED_AFTER_MS;
      times.lastAt = ms;
      routes.set(organizationId, key, times);
      if (dueAt(times) <= ms) start(organizationId);
    },
    askDue() {
      const ms = now().getTime();
      for (const organizationId of routes.organizations()) {
        if (nextOf(organizationId, ms) !== undefined) start(organizationId);
        // One that nothing is to be asked about and that has rested is as good as new.
        routes.drop(
          organizationId,
          (times) => dueAt(times) === Number.POSITIVE_INFINITY && ms > times.quietUntil + WAVE_QUIET_MS,
        );
      }
    },
    forget: (organizationId) => routes.forget(organizationId),
    clear: () => routes.clear(),
    size: () => routes.size(),
  };
}
