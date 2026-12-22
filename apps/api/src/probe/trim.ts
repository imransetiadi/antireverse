import type { OwnedDb } from "../db/db.ts";
import { readSystemOrganization } from "../stores/system-organizations.ts";
import type { ProbeTenant } from "./tenant.ts";

// Slice 28d (GA hardening, D-265): what the probe Organization stores grows without a person to prune it. Each
// cycle publishes a Policy version and the route writes an audit entry; Events already age out under the 7-day
// retention. The trim bounds the rest, for the registered probe Organization only (asked of the registry before
// anything is deleted; any other is refused): the newest `keepVersions` Policy versions of each Environment stay (the
// probe's Shield reads the newest), and audit entries older than `keepAuditDays` go except the newest of them, which keeps a link under the entries that stay.
// The audit chain of this one Organization is therefore a rolling window, not a record from its first entry: nobody
// signs in to it and it holds no tenant data. The chain head is untouched, so the next entry still follows it.

export const PROBE_KEEP_VERSIONS = 50;
export const PROBE_KEEP_AUDIT_DAYS = 1;
/** How often the API trims while probes are on. */
export const PROBE_TRIM_EVERY_MS = 6 * 60 * 60 * 1000;

export interface ProbeTrimResult {
  versions: number;
  auditEntries: number;
}

export async function trimProbeTenant(options: {
  db: OwnedDb;
  tenant: Pick<ProbeTenant, "organizationId" | "appId">;
  now?: (() => Date) | undefined;
  keepVersions?: number | undefined;
  keepAuditDays?: number | undefined;
}): Promise<ProbeTrimResult> {
  const { db, tenant } = options;
  const keepVersions = Math.max(1, options.keepVersions ?? PROBE_KEEP_VERSIONS);
  const cutoff = new Date(
    (options.now ?? (() => new Date()))().getTime() - (options.keepAuditDays ?? PROBE_KEEP_AUDIT_DAYS) * 86_400_000,
  );
  return db.owner(async (q) => {
    // Slice 28g: what is deleted hangs on the registry, not on the caller being right about whose rows these are.
    const registered = await readSystemOrganization(q, "probe");
    if (registered?.organizationId !== tenant.organizationId || registered.appId !== tenant.appId) {
      throw new Error("Only the registered probe Organization is trimmed.");
    }
    // Versions count up per Environment, so the newest are kept per Environment too.
    const versions = await q.query<{ n: string }>(
      `WITH newest AS (SELECT environment, max(version) AS version FROM policy_versions
         WHERE organization_id = $1 AND app_id = $2 GROUP BY environment),
       gone AS (DELETE FROM policy_versions p USING newest n
         WHERE p.organization_id = $1 AND p.app_id = $2 AND p.environment = n.environment
           AND p.version <= n.version - $3
         RETURNING 1) SELECT count(*) AS n FROM gone`,
      [tenant.organizationId, tenant.appId, keepVersions],
    );
    const entries = await q.query<{ n: string }>(
      `WITH gone AS (DELETE FROM audit_entries
       WHERE organization_id = $1 AND at < $2::timestamptz
         AND seq < (SELECT max(seq) FROM audit_entries WHERE organization_id = $1 AND at < $2::timestamptz)
       RETURNING 1) SELECT count(*) AS n FROM gone`,
      [tenant.organizationId, cutoff.toISOString()],
    );
    return { versions: Number(versions.rows[0]?.n ?? 0), auditEntries: Number(entries.rows[0]?.n ?? 0) };
  });
}
