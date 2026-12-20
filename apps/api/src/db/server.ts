// The PostgreSQL server backend (slice 28a): a node-postgres pool behind the same `OwnedDb` the PGlite backend gives.
// Differences that matter, all on purpose:
//   - No session-level role. A pooled connection is shared by every request, so each transaction switches to the
//     request role with `SET LOCAL ROLE ar_app` and sets `app.tenant_id` for that transaction only; both end with
//     the transaction, and a connection goes back to the pool as the owner with no tenant.
//   - Migrations run as the URL's user, once, under a session advisory lock on one dedicated connection, so two API
//     instances starting together do not race. The role `ar_app` is created by the first migration.
//   - No pid lock and no in-process lock: the server is the arbiter.
import pg from "pg";
import type { Db, OwnedDb, Queryable } from "./db.ts";
import type { SqlEngine, SqlRunner } from "./engine.ts";
import { migrate } from "./migrate.ts";

/**
 * A server is shared: a role is global to the cluster, so it may exist already (a second database on the server, or a
 * role the operator made because the migration user may not create roles). The first migration creates `ar_app`
 * unconditionally; on a server that statement only runs when the role is missing.
 */
export function tolerateExistingRole(sql: string): string {
  return sql.replace(
    /^CREATE ROLE ar_app ([^;]*);/m,
    // Not a bare IF NOT EXISTS: two databases on one server may migrate at the same moment (an advisory lock is per
    // database, a role is per cluster), and the loser of the race gets duplicate_object or unique_violation.
    "DO $role$ BEGIN CREATE ROLE ar_app $1; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $role$;",
  );
}

const MIGRATION_LOCK_KEY = 7_283_001_001; // arbitrary, fixed: "Airverse migrations"
const REQUEST_ROLE = "ar_app";

export interface ServerDbOptions {
  /** postgres://user:password@host:port/database (never logged). */
  url: string;
  /** Largest number of connections in the pool. Default 10. */
  poolSize?: number;
  migrationsDirectory: string;
}

function runnerOf(client: pg.PoolClient): SqlRunner {
  return {
    query: (sql, params) => client.query(sql, params as unknown[]) as never,
    exec: (sql) => client.query(sql),
  };
}

/** An engine that runs everything on one connection, `BEGIN` … `COMMIT` for each transaction. */
export function singleConnection(client: pg.PoolClient): SqlEngine {
  const run = runnerOf(client);
  return {
    ...run,
    async transaction(fn) {
      await client.query("BEGIN");
      try {
        const value = await fn(run);
        await client.query("COMMIT");
        return value;
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      }
    },
  };
}

export async function openServerDb(options: ServerDbOptions): Promise<OwnedDb> {
  const pool = new pg.Pool({ connectionString: options.url, max: options.poolSize ?? 10 });
  // An idle connection that the server drops must not crash the process; the next query reports it.
  pool.on("error", () => {});
  try {
    const client = await pool.connect();
    try {
      await client.query("SELECT pg_advisory_lock($1)", [MIGRATION_LOCK_KEY]);
      try {
        await migrate(singleConnection(client), options.migrationsDirectory, tolerateExistingRole);
      } finally {
        await client.query("SELECT pg_advisory_unlock($1)", [MIGRATION_LOCK_KEY]).catch(() => {});
      }
    } finally {
      client.release();
    }
  } catch (error) {
    await pool.end().catch(() => {});
    throw error;
  }

  async function inTransaction<T>(role: boolean, tenant: string, fn: (q: Queryable) => Promise<T>): Promise<T> {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      try {
        if (role) await client.query(`SET LOCAL ROLE ${REQUEST_ROLE}`);
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenant]);
        const value = await fn({ query: (sql, params) => client.query(sql, params as unknown[]) as never });
        await client.query("COMMIT");
        return value;
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      }
    } finally {
      client.release();
    }
  }

  let closing: Promise<void> | undefined;
  const db: OwnedDb & Db = {
    tx: (scope, fn) => inTransaction(true, scope === "none" ? "" : scope.organizationId, fn),
    owner: (fn) => inTransaction(false, "", fn),
    close() {
      closing ??= pool.end();
      return closing;
    },
  };
  return db;
}
