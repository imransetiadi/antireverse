// The set-up of each App for the stand-in API (slice 16): when each step was first done, per Environment.
// Shield: the first Event received. Guard: the first Event whose attestation is valid, whatever the verdict.
// Harden: the earliest registered Build. The stored Event list is capped, so first sightings are kept here.

/** @param {string | null} current @param {string} candidate */
const earliest = (current, candidate) => (current === null || candidate < current ? candidate : current);

/**
 * Slice 56: the Shield versions an App reports, for the stand-in API: a server of its Environment that was left on 0.2.0,
 * which has a known hole, and one that was upgraded and then taken away. Checked by a test against the protocol.
 * @param {string} environment @param {number} now
 */
export function shieldVersions(environment, now) {
  const hoursAgo = (/** @type {number} */ hours) => new Date(now - hours * 3_600_000).toISOString();
  return [
    {
      environment,
      versions: [
        { version: "0.2.0", first_seen_at: hoursAgo(200), last_seen_at: hoursAgo(0) },
        { version: "0.3.0", first_seen_at: hoursAgo(30), last_seen_at: hoursAgo(5) },
      ],
    },
  ];
}

export function createSetupStore() {
  /** @type {Map<string, string>} "<App id>/<Environment>/<step>" → when it was first done */
  const firsts = new Map();

  /** @param {string} key @param {string} at */
  const see = (key, at) => firsts.set(key, earliest(firsts.get(key) ?? null, at));

  return {
    /** Records an Event as the API ingests it. */
    recordEvent(event) {
      const prefix = `${event.app_id}/${event.environment}`;
      see(`${prefix}/shield`, event.received_at);
      if (event.attestation?.status === "valid") see(`${prefix}/guard`, event.received_at);
    },

    /** The `setup` of the response body for one App Environment, given the App's Builds. */
    setup(appId, environment, builds) {
      let harden = null;
      for (const one of builds) if (one.environment === environment) harden = earliest(harden, one.registered_at);
      const prefix = `${appId}/${environment}`;
      return {
        environment,
        shield: { done_at: firsts.get(`${prefix}/shield`) ?? null },
        guard: { done_at: firsts.get(`${prefix}/guard`) ?? null },
        harden: { done_at: harden },
      };
    },
  };
}
