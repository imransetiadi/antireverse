import type { MessageKey } from "./t.ts";

/**
 * The version of `@antireverse/shield-node`, `@antireverse/guard` and `@antireverse/harden` that is on npm: the one
 * the set-up snippets install. The only place the Console names it. A test (setup-components.test.tsx) fails when it
 * is not the newest folder under `releases/` of the repository, so it moves when a release is recorded, not before.
 */
export const RELEASED_VERSION = "0.3.0";

/** A release that closed a security hole in Shield, and what the hole was, in a sentence for the customer. */
export interface ShieldSecurityRelease {
  readonly version: string;
  readonly what: MessageKey;
}

/**
 * The releases that closed a security hole in Shield, the oldest first (slice 56, D-426): an App that runs an older one
 * is told. A test (shield-version.test.tsx) fails when a released version with an entry marked **Security** for Shield
 * in the change log is missing here, or the other way round.
 */
export const SHIELD_SECURITY_RELEASES: readonly ShieldSecurityRelease[] = [
  { version: "0.3.0", what: "shieldVersion.hole.0.3.0" },
];
