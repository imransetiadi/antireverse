// The Detector's windows in memory: a map per Organization with a bound for each and one for all. Both evict what was
// updated least recently, so that a flood of one Organization costs only its own windows.

/** A group of one Organization that holds more than this part of its bound gives way before all others. */
const CROWD = 0.1;
/** With a weight, the lightest of this many gives way: those that were updated least recently. */
const WEIGHED = 8;

export interface Windows<W> {
  get(organizationId: string, key: string): W | undefined;
  /** Keeps the window as the newest of its Organization, and evicts what is over a bound. */
  set(organizationId: string, key: string, window: W): void;
  remove(organizationId: string, key: string): void;
  forget(organizationId: string): void;
  clear(): void;
  size(): number;
}

/**
 * At most `perOrganization` windows for each and `inAll` for all: over the latter, the Organization that holds the most
 * gives way. With `groupOf`, a group (a network) that holds more than a tenth of its Organization's bound gives way
 * before the others of the Organization do: one network that floods evicts its own. With `weigh`, the lightest of the
 * few that were updated least recently gives way: what somebody gathered slowly outlives many that come once.
 */
export function createWindows<W>(
  bounds: { inAll: number; perOrganization: number },
  { groupOf, weigh }: { groupOf?: (window: W) => string | null; weigh?: (window: W) => number } = {},
): Windows<W> {
  // Insertion order is recency: a window is deleted and inserted again on every update.
  const all = new Map<string, Map<string, W>>();
  let total = 0;

  function remove(organizationId: string, key: string): void {
    const own = all.get(organizationId);
    if (own === undefined || !own.delete(key)) return;
    total--;
    if (own.size === 0) all.delete(organizationId);
  }

  function evictFrom(organizationId: string, own: ReadonlyMap<string, W>): void {
    let victim = own.keys().next().value;
    if (weigh !== undefined) {
      let least = Number.POSITIVE_INFINITY;
      let left = WEIGHED;
      for (const [key, window] of own) {
        const weight = weigh(window);
        if (weight < least) [least, victim] = [weight, key];
        if (--left === 0) break;
      }
    }
    if (groupOf !== undefined) {
      /** Of each group its least recently updated window, and how many it holds. */
      const groups = new Map<string | null, { oldest: string; held: number }>();
      for (const [key, window] of own) {
        const group = groups.get(groupOf(window));
        if (group === undefined) groups.set(groupOf(window), { oldest: key, held: 1 });
        else group.held++;
      }
      let most = bounds.perOrganization * CROWD;
      for (const { oldest, held } of groups.values()) {
        if (held > most) [most, victim] = [held, oldest];
      }
    }
    if (victim !== undefined) remove(organizationId, victim);
  }

  return {
    get: (organizationId, key) => all.get(organizationId)?.get(key),
    set(organizationId, key, window) {
      remove(organizationId, key);
      let own = all.get(organizationId);
      if (own === undefined) {
        own = new Map();
        all.set(organizationId, own);
      }
      own.set(key, window);
      total++;
      if (own.size > bounds.perOrganization) evictFrom(organizationId, own);
      if (total <= bounds.inAll) return;
      let largest: [string, Map<string, W>] | undefined;
      for (const entry of all) if (largest === undefined || entry[1].size > largest[1].size) largest = entry;
      if (largest !== undefined) evictFrom(...largest);
    },
    remove,
    forget(organizationId) {
      total -= all.get(organizationId)?.size ?? 0;
      all.delete(organizationId);
    },
    clear() {
      all.clear();
      total = 0;
    },
    size: () => total,
  };
}
