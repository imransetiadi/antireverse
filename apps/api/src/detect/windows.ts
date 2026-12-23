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
  /** The Organizations that have windows, and those of one: the least recently updated first. */
  organizations(): string[];
  of(organizationId: string): W[];
  /** Removes the windows of an Organization that `over` says are. */
  drop(organizationId: string, over: (window: W) => boolean): void;
  forget(organizationId: string): void;
  clear(): void;
  size(): number;
}

export interface WindowOptions<W> {
  groupOf?: (window: W) => string | null;
  weigh?: (window: W) => number;
  /** What a window holds, as of its last `set`, and how much of it is kept at most. */
  size?: { of: (window: W) => number; inAll: number; perOrganization: number };
}

/** The windows of one Organization. Insertion order is recency: one is deleted and inserted again on every update. */
interface Own<W> {
  windows: Map<string, { window: W; size: number }>;
  size: number;
}

/**
 * At most `perOrganization` windows for each and `inAll` for all: over the latter, the Organization that holds the most
 * gives way. With `groupOf`, a group (a network) that holds more than a tenth of its Organization's bound gives way
 * before the others of the Organization do: one network that floods evicts its own. With `weigh`, the lightest of the
 * few that were updated least recently gives way: what somebody gathered slowly outlives many that come once. With
 * `size`, the same happens until what all windows hold is within its bounds.
 */
export function createWindows<W>(
  bounds: { inAll: number; perOrganization: number },
  { groupOf, weigh, size }: WindowOptions<W> = {},
): Windows<W> {
  const all = new Map<string, Own<W>>();
  let total = 0;
  let held = 0;

  function remove(organizationId: string, key: string): void {
    const own = all.get(organizationId);
    const entry = own?.windows.get(key);
    if (own === undefined || entry === undefined) return;
    own.windows.delete(key);
    own.size -= entry.size;
    held -= entry.size;
    total--;
    if (own.windows.size === 0) all.delete(organizationId);
  }

  function evictFrom(organizationId: string, { windows }: Own<W>): void {
    let victim = windows.keys().next().value;
    if (weigh !== undefined) {
      let least = Number.POSITIVE_INFINITY;
      let left = WEIGHED;
      for (const [key, { window }] of windows) {
        const weight = weigh(window);
        if (weight < least) [least, victim] = [weight, key];
        if (--left === 0) break;
      }
    }
    if (groupOf !== undefined) {
      /** Of each group its least recently updated window, and how many it holds. */
      const groups = new Map<string | null, { oldest: string; held: number }>();
      for (const [key, { window }] of windows) {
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

  /** The Organization that holds the most. */
  function largest(by: (own: Own<W>) => number): [string, Own<W>] | undefined {
    let most: [string, Own<W>] | undefined;
    for (const entry of all) if (most === undefined || by(entry[1]) > by(most[1])) most = entry;
    return most;
  }

  return {
    get: (organizationId, key) => all.get(organizationId)?.windows.get(key)?.window,
    set(organizationId, key, window) {
      remove(organizationId, key);
      let own = all.get(organizationId);
      if (own === undefined) {
        own = { windows: new Map(), size: 0 };
        all.set(organizationId, own);
      }
      const entry = { window, size: size?.of(window) ?? 0 };
      own.windows.set(key, entry);
      own.size += entry.size;
      held += entry.size;
      total++;
      if (own.windows.size > bounds.perOrganization) evictFrom(organizationId, own);
      if (total > bounds.inAll) {
        const most = largest(({ windows }) => windows.size);
        if (most !== undefined) evictFrom(...most);
      }
      if (size === undefined) return;
      while (own.size > size.perOrganization) evictFrom(organizationId, own);
      while (held > size.inAll) {
        const most = largest((one) => one.size);
        if (most === undefined) return;
        evictFrom(...most);
      }
    },
    remove,
    organizations: () => [...all.keys()],
    of: (organizationId) => [...(all.get(organizationId)?.windows.values() ?? [])].map(({ window }) => window),
    drop(organizationId, over) {
      for (const [key, { window }] of all.get(organizationId)?.windows ?? []) {
        if (over(window)) remove(organizationId, key);
      }
    },
    forget(organizationId) {
      const own = all.get(organizationId);
      total -= own?.windows.size ?? 0;
      held -= own?.size ?? 0;
      all.delete(organizationId);
    },
    clear() {
      all.clear();
      total = 0;
      held = 0;
    },
    size: () => total,
  };
}
