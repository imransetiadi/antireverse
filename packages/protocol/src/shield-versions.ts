// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { ENVIRONMENTS } from "./constants.ts";
import type { EventBatch } from "./events.ts";
import { deepFreeze } from "./shared.ts";

// Which versions of Shield an App reports (slice 56). Every batch of Events names the version that sent it; the API
// keeps, per App Environment and version, when it was first and last seen (D-421). The text is the sender's: whoever
// holds a Shield key can name another version.

export const SHIELD_VERSION_LIMITS = deepFreeze({
  /** Versions kept per App Environment; the one unseen for the longest goes first. */
  perEnvironment: 10,
  /** The last time is written again only when it is this old, so that most batches write nothing. */
  renewMs: 600_000,
  /** A version runs when it was seen this long ago or later (D-427). */
  runningMs: 3_600_000,
});

/** The name Shield gives itself in a batch. Another sender's versions are not Shield's. */
const SHIELD_SDK_NAME = "shield-node";

/**
 * A version as Shield is published: three plain numbers (D-428). The Console names it in a warning, so no word that the
 * holder of a Shield key chose fits in, as one would in a pre-release. The table's CHECK is the same (migration 0078).
 */
const SHIELD_VERSION_PATTERN = /^(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){2}$/;

/** The Shield version that a batch reports, or null when another sender wrote it or the text is no such version. */
export function reportedShieldVersion(sdk: EventBatch["sdk"]): string | null {
  return sdk.name === SHIELD_SDK_NAME && SHIELD_VERSION_PATTERN.test(sdk.version) ? sdk.version : null;
}

const ShieldVersionSchema = z.object({
  version: z.string().regex(SHIELD_VERSION_PATTERN),
  first_seen_at: z.iso.datetime(),
  /** Exact to `renewMs`. */
  last_seen_at: z.iso.datetime(),
});
export type ShieldVersion = z.infer<typeof ShieldVersionSchema>;

/** One App Environment that reported, its versions the latest seen first. */
export const EnvironmentShieldVersionsSchema = z.object({
  environment: z.enum(ENVIRONMENTS),
  versions: z.array(ShieldVersionSchema).min(1),
});
export type EnvironmentShieldVersions = z.infer<typeof EnvironmentShieldVersionsSchema>;

/**
 * The versions of one App Environment that run at `now` (D-427): those seen within the last hour. When none was, the one
 * seen last: an App without visitors goes on running it. So an old version is gone an hour after its last report, also
 * when nobody comes after the upgrade; and a report of an API process whose clock is ahead hides no other version.
 */
export function runningVersions(versions: readonly ShieldVersion[], now: number): ShieldVersion[] {
  const seenAt = (entry: ShieldVersion): number => Date.parse(entry.last_seen_at);
  const recent = versions.filter((entry) => seenAt(entry) >= now - SHIELD_VERSION_LIMITS.runningMs);
  if (recent.length > 0) return recent;
  const latest = Math.max(...versions.map(seenAt));
  return versions.filter((entry) => seenAt(entry) === latest);
}

/** Two Environments: one that was never upgraded, one that was. */
export const EXAMPLE_APP_SHIELD_VERSIONS: EnvironmentShieldVersions[] = deepFreeze([
  {
    environment: "production",
    versions: [
      { version: "0.2.0", first_seen_at: "2026-12-20T09:00:00.000Z", last_seen_at: "2026-12-24T08:00:00.000Z" },
    ],
  },
  {
    environment: "staging",
    versions: [
      { version: "0.3.0", first_seen_at: "2026-12-23T10:00:00.000Z", last_seen_at: "2026-12-24T07:55:00.000Z" },
      { version: "0.2.0", first_seen_at: "2026-12-20T08:30:00.000Z", last_seen_at: "2026-12-23T10:05:00.000Z" },
    ],
  },
]);
