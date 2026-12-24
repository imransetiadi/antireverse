import { newId } from "@antireverse/protocol/server";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type OwnedDb, openDb } from "../src/db/db.ts";

// The PostgreSQL server backend (slice 28a). Runs only where a server is given: AR_TEST_DATABASE_URL names an
// administrator connection (CI starts a service container; locally a throwaway server). Each run uses a database
// of its own, created and dropped here.
const ADMIN_URL = process.env.AR_TEST_DATABASE_URL;
vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

describe.skipIf(!ADMIN_URL)("PostgreSQL server backend", () => {
  const name = `ar_test_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
  let url = "";
  let db: OwnedDb;

  beforeAll(async () => {
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${name}`);
    await admin.end();
    const target = new URL(ADMIN_URL as string);
    target.pathname = `/${name}`;
    url = target.toString();
    db = await openDb({ databaseUrl: url });
  });

  afterAll(async () => {
    await db?.close();
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.end();
  });

  it("applies every migration and runs requests as ar_app with no tenant left behind", async () => {
    const tables = await db.tx("none", (q) =>
      q.query<{ tablename: string }>("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"),
    );
    expect(tables.rows.map((r) => r.tablename)).toEqual(
      expect.arrayContaining(["organizations", "apps", "api_keys", "events"]),
    );
    for (let i = 0; i < 30; i++) {
      const { rows } = await db.tx({ organizationId: "org_x" }, (q) =>
        q.query<{ u: string; t: string }>("SELECT current_user AS u, current_setting('app.tenant_id', true) AS t"),
      );
      expect(rows[0]).toEqual({ u: "ar_app", t: "org_x" });
    }
    // A pooled connection comes back as the owner with no tenant: the next scope never sees the last one's.
    const { rows } = await db.tx("none", (q) =>
      q.query<{ t: string }>("SELECT current_setting('app.tenant_id', true) AS t"),
    );
    expect(rows[0]?.t).toBe("");
  });

  it("keeps tenants apart, concurrently, on pooled connections", async () => {
    const orgs = [newId("org"), newId("org"), newId("org")];
    await Promise.all(
      orgs.map((id) =>
        db.tx({ organizationId: id }, (q) => q.query("INSERT INTO organizations (id, name) VALUES ($1, $2)", [id, id])),
      ),
    );
    const seen = await Promise.all(
      Array.from({ length: 60 }, (_, i) => {
        const id = orgs[i % 3] as string;
        return db
          .tx({ organizationId: id }, (q) => q.query<{ id: string }>("SELECT id FROM organizations"))
          .then((r) => [id, r.rows.map((x) => x.id)] as const);
      }),
    );
    for (const [id, ids] of seen) expect(ids).toEqual([id]);
    await expect(
      db.tx({ organizationId: orgs[0] as string }, (q) =>
        q.query("INSERT INTO organizations (id, name) VALUES ($1, 'x')", [orgs[1]]),
      ),
    ).rejects.toThrow();
  });

  it("keeps the earlier receipt when two first batches of an App Environment race (slice 39)", async () => {
    const [organizationId, appId] = [newId("org"), newId("app")];
    const scope = { organizationId };
    await db.tx(scope, async (q) => {
      await q.query("INSERT INTO organizations (id, name) VALUES ($1, 'Racing')", [organizationId]);
      await q.query("INSERT INTO apps (id, organization_id, name) VALUES ($1, $2, 'Shop')", [appId, organizationId]);
    });
    // On connections of its own: `db.tx` lets the transactions of one Organization take turns.
    const batch = async () => {
      const client = new pg.Client({ connectionString: url });
      await client.connect();
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [organizationId]);
      return {
        record: (at: string) => client.query("SELECT setup_first_event($1, 'staging', $2::timestamptz)", [appId, at]),
        end: () => client.query("COMMIT").finally(() => client.end()),
      };
    };
    const [first, second] = [await batch(), await batch()];
    await first.record("2026-12-23T10:00:00Z");
    const later = second.record("2026-12-23T10:00:02Z");
    // It waits for the first, whose row it cannot see yet.
    await vi.waitFor(async () => {
      const { rows } = await db.owner((q) =>
        q.query("SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"),
      );
      expect(rows).toHaveLength(1);
    }, 10_000);
    await first.end();
    await later;
    await second.end();
    const { rows } = await db.tx(scope, (q) => q.query("SELECT shield_first_at FROM setup_milestones"));
    expect(rows).toEqual([{ shield_first_at: new Date("2026-12-23T10:00:00Z") }]);
  });

  it("rolls back a failed transaction and stays usable", async () => {
    const id = newId("org");
    await expect(
      db.tx({ organizationId: id }, async (q) => {
        await q.query("INSERT INTO organizations (id, name) VALUES ($1, 'a')", [id]);
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    const { rows } = await db.tx({ organizationId: id }, (q) => q.query("SELECT id FROM organizations"));
    expect(rows).toHaveLength(0);
  });

  it("opens a second instance on the same database without migrating twice", async () => {
    const second = await openDb({ databaseUrl: url });
    const { rows } = await second.owner((q) =>
      q.query<{ n: string }>("SELECT count(*)::text AS n FROM schema_migrations"),
    );
    expect(Number(rows[0]?.n)).toBeGreaterThan(40);
    await second.close();
  });

  it("refuses a database that a newer version migrated, unless its newest migration is named (slice 64)", async () => {
    const newest = "9999_newest.sql";
    await db.owner((q) => q.query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, 'x')", [newest]));
    try {
      await expect(openDb({ databaseUrl: url })).rejects.toThrow(`AR_ACCEPT_NEWER_DATABASE=${newest}`);
      const warnings: string[] = [];
      const other = await openDb({ databaseUrl: url, acceptNewer: newest, warn: (line) => warnings.push(line) });
      const { rows } = await other.tx("none", (q) => q.query<{ u: string }>("SELECT current_user AS u"));
      await other.close();
      expect(rows[0]?.u).toBe("ar_app");
      expect(warnings).toHaveLength(1);
    } finally {
      await db.owner((q) => q.query("DELETE FROM schema_migrations WHERE version = $1", [newest]));
    }
  });

  it("migrates a second database on the same server, where ar_app already exists", async () => {
    const second = `${name}_2`;
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${second}`);
    const target = new URL(ADMIN_URL as string);
    target.pathname = `/${second}`;
    try {
      const other = await openDb({ databaseUrl: target.toString() });
      const { rows } = await other.tx("none", (q) => q.query<{ u: string }>("SELECT current_user AS u"));
      expect(rows[0]?.u).toBe("ar_app");
      await other.close();
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS ${second} WITH (FORCE)`);
      await admin.end();
    }
  });
});

describe.skipIf(!ADMIN_URL)("PostgreSQL server backend, first start of several databases at once", () => {
  it("migrates four fresh databases concurrently on one server, whoever creates ar_app first", async () => {
    const stem = `ar_race_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const names = [1, 2, 3, 4].map((n) => `${stem}_${n}`);
    const admin = new pg.Client({ connectionString: ADMIN_URL });
    await admin.connect();
    try {
      // The role may exist already (another test file): the race is real only on a cluster that has none yet.
      for (const name of names) await admin.query(`CREATE DATABASE ${name}`);
      const urls = names.map((name) => {
        const url = new URL(ADMIN_URL as string);
        url.pathname = `/${name}`;
        return url.toString();
      });
      const dbs = await Promise.all(urls.map((url) => openDb({ databaseUrl: url })));
      for (const db of dbs) {
        const { rows } = await db.tx("none", (q) => q.query<{ u: string }>("SELECT current_user AS u"));
        expect(rows[0]?.u).toBe("ar_app");
        await db.close();
      }
    } finally {
      for (const name of names) await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await admin.end();
    }
  });
});
