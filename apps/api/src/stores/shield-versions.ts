import { ENVIRONMENTS, type Environment, type EnvironmentShieldVersions } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";

/**
 * The Shield versions that one App of the transaction's Organization reports (slice 56), by Environment, the latest seen
 * first. They are written with each batch of Events (`addRequests`). Read only.
 */
export async function shieldVersions(
  q: Queryable,
  target: { organizationId: string; appId: string },
): Promise<EnvironmentShieldVersions[]> {
  const { rows } = await q.query<{
    environment: Environment;
    version: string;
    first_seen_at: Date;
    last_seen_at: Date;
  }>(
    `SELECT environment, version, first_seen_at, last_seen_at FROM shield_versions
     WHERE organization_id = $1 AND app_id = $2
     ORDER BY last_seen_at DESC, version DESC`,
    [target.organizationId, target.appId],
  );
  return ENVIRONMENTS.map((environment) => ({
    environment,
    versions: rows
      .filter((row) => row.environment === environment)
      .map((row) => ({
        version: row.version,
        first_seen_at: row.first_seen_at.toISOString(),
        last_seen_at: row.last_seen_at.toISOString(),
      })),
  })).filter((entry) => entry.versions.length > 0);
}
