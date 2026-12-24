import {
  compareSemver,
  type Environment,
  type EnvironmentShieldVersions,
  runningVersions,
} from "@antireverse/protocol";
import { RELEASED_VERSION, SHIELD_SECURITY_RELEASES, type ShieldSecurityRelease } from "@/lib/released-version.ts";

// Slice 56 (D-423, D-427, D-429): what a Shield version that an App reports means. Pure.

/**
 * `hole`: later releases closed a security hole, the oldest first. `older`: a newer version is released, and none after
 * it closed a hole. `newer`: later than this Console knows, so it says nothing about it.
 */
export type ShieldVerdict =
  | { kind: "hole"; releases: readonly ShieldSecurityRelease[] }
  | { kind: "older" | "newest" | "newer" };

export function judgeShieldVersion(
  version: string,
  released: string = RELEASED_VERSION,
  security: readonly ShieldSecurityRelease[] = SHIELD_SECURITY_RELEASES,
): ShieldVerdict {
  const releases = security.filter((release) => compareSemver(version, release.version) < 0);
  if (releases.length > 0) return { kind: "hole", releases };
  const order = compareSemver(version, released);
  return { kind: order < 0 ? "older" : order === 0 ? "newest" : "newer" };
}

/** An Environment that runs versions with a known hole now. */
export interface ExposedEnvironment {
  environment: Environment;
  /** Those versions, the newest first. */
  versions: readonly string[];
}

/**
 * What the App's Environments run now with a known hole: by Environment, and each hole that is open once, the oldest
 * release first.
 */
export function exposure(
  reported: readonly EnvironmentShieldVersions[],
  now: number,
): { environments: ExposedEnvironment[]; releases: ShieldSecurityRelease[] } {
  const open = new Set<ShieldSecurityRelease>();
  const environments = reported.flatMap(({ environment, versions }) => {
    const exposed = runningVersions(versions, now).flatMap(({ version }) => {
      const verdict = judgeShieldVersion(version);
      if (verdict.kind !== "hole") return [];
      for (const release of verdict.releases) open.add(release);
      return [version];
    });
    return exposed.length === 0
      ? []
      : [{ environment, versions: exposed.sort((left, right) => compareSemver(right, left)) }];
  });
  return { environments, releases: SHIELD_SECURITY_RELEASES.filter((release) => open.has(release)) };
}
