// Slice 28h: the API on a PostgreSQL server as an ordinary user: no superuser, no way around row-level security, as
// managed services give one. Found by hand: the migrations passed, then every request failed ("permission denied to set
// role"), and with that granted every admin key answered 401, because the tables forced row-level security on their own
// owner. Runs only where a server is given (AR_TEST_DATABASE_URL, an administrator's connection).
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CreateOrganizationResponseSchema } from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { backupServer, restoreServer } from "../src/backup/server-backup.ts";
import { type OwnedDb, openDb } from "../src/db/db.ts";
import { openServerDb } from "../src/db/server.ts";
import { SIGNING_KEY_FILE } from "../src/key-files.ts";
import { migrationFiles, migrationSql } from "./era-seed.ts";
import { bearer, json, makeTestApi } from "./helpers.ts";
import { asAdministrator, createRole, urlFor } from "./plain-user.ts";

const ADMIN_URL = process.env.AR_TEST_DATABASE_URL ?? "";
/** The run has a server of its own that never held `ar_app` (CI's first step on the service container). */
const FRESH = process.env.AR_TEST_FRESH_SERVER === "1";
vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const stem = `ar_pu_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
const PASSWORD = "plain";
const created: { databases: string[]; roles: string[] } = { databases: [], roles: [] };
const admin = (...statements: string[]) => asAdministrator(ADMIN_URL, statements);

/** A new login role with `attributes`, and a new database it owns. */
async function userWithDatabase(name: string, attributes = ""): Promise<{ user: string; url: string }> {
  const user = `${stem}_${name}`;
  await admin(`CREATE ROLE ${user} LOGIN PASSWORD '${PASSWORD}' ${attributes}`);
  created.roles.push(user);
  await admin(`CREATE DATABASE ${user} OWNER ${user}`);
  created.databases.push(user);
  return { user, url: urlFor(ADMIN_URL, user, { name: user, password: PASSWORD }) };
}

/** What a request and the owner's own work see of two Organizations. */
async function expectWorking(db: OwnedDb): Promise<void> {
  const [a, b] = [newId("org"), newId("org")];
  for (const id of [a, b])
    await db.tx({ organizationId: id }, (q) => q.query("INSERT INTO organizations (id, name) VALUES ($1, 'x')", [id]));
  const seen = (scope: Parameters<OwnedDb["tx"]>[0]) =>
    db.tx(scope, (q) => q.query<{ id: string }>("SELECT id FROM organizations")).then((r) => r.rows.map((x) => x.id));
  expect(await seen({ organizationId: a })).toEqual([a]);
  expect(await seen("none")).toEqual([]);
  const owned = await db.owner((q) =>
    q.query<{ id: string }>("SELECT id FROM organizations WHERE id = ANY ($1)", [[a, b]]),
  );
  expect(owned.rows.map((row) => row.id).sort()).toEqual([a, b].sort());
}

afterAll(async () => {
  if (ADMIN_URL === "") return;
  for (const name of created.databases) await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  for (const name of created.roles) await admin(`DROP ROLE IF EXISTS ${name}`);
});

// A role belongs to the whole server, so these need one that no other test uses at the same time.
describe.skipIf(ADMIN_URL === "" || !FRESH)("a server that never held ar_app", () => {
  it("refuses a user that may not create the role, and says what an administrator runs", async () => {
    const { user, url } = await userWithDatabase("nocreate");
    await expect(openDb({ databaseUrl: url })).rejects.toThrow(
      `The database user "${user}" may not create the role ar_app. As an administrator, run: CREATE ROLE ar_app NOLOGIN; GRANT ar_app TO "${user}";`,
    );
  });

  it("refuses a restore in the same words", async () => {
    const { user, url } = await userWithDatabase("norestore");
    const dir = mkdtempSync(join(tmpdir(), "ar-plain-restore-"));
    try {
      mkdirSync(join(dir, "keys"));
      writeFileSync(join(dir, "keys", SIGNING_KEY_FILE), "{}");
      backupServer({ url, keyDir: join(dir, "keys"), to: join(dir, "backup") });
      await expect(restoreServer({ url, keyDir: join(dir, "keys-2"), from: join(dir, "backup") })).rejects.toThrow(
        `The database user "${user}" may not create the role ar_app. As an administrator, run: CREATE ROLE ar_app NOLOGIN; GRANT ar_app TO "${user}";`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("lets a user that may create roles make it and take it on, with nothing done by hand", async () => {
    const { url } = await userWithDatabase("creator", "CREATEROLE");
    const db = await openDb({ databaseUrl: url });
    try {
      await expectWorking(db);
    } finally {
      await db.close();
    }
  });

  it.each(["SUPERUSER", "BYPASSRLS"])("refuses a request role that has %s", async (attribute) => {
    await admin(`ALTER ROLE ar_app ${attribute}`);
    try {
      await expect(openDb({ databaseUrl: urlFor(ADMIN_URL, "postgres") })).rejects.toThrow(
        "The role ar_app is not bound by row-level security. As an administrator, run: ALTER ROLE ar_app NOSUPERUSER NOBYPASSRLS;",
      );
    } finally {
      await admin(`ALTER ROLE ar_app NO${attribute}`);
    }
  });
});

describe.skipIf(ADMIN_URL === "")("an ordinary database user", () => {
  let user = "";
  let url = "";
  let db: OwnedDb;

  beforeAll(async () => {
    await admin(createRole("ar_app", "NOLOGIN"));
    ({ user, url } = await userWithDatabase("owner"));
    await admin(`GRANT ar_app TO ${user}`);
    db = await openDb({ databaseUrl: url });
  });
  afterAll(async () => db?.close());

  it("keeps tenants apart for requests, and sees all of them in its own work", async () => {
    await expectWorking(db);
  });

  it("answers an admin key, which is looked up before the tenant is known", async () => {
    const api = await makeTestApi({ db });
    const made = await api.app.request("/v1/organizations", json({ name: "Acme" }));
    const { admin_key } = CreateOrganizationResponseSchema.parse(await made.json());
    expect((await api.app.request("/v1/organization", { headers: bearer(admin_key.key) })).status).toBe(200);
    expect((await api.app.request("/v1/apps", { headers: bearer(admin_key.key) })).status).toBe(200);
  });

  it("is refused at the start, with the statement to run, when it may not take the role on", async () => {
    const other = await userWithDatabase("ungranted");
    await expect(openDb({ databaseUrl: other.url })).rejects.toThrow(
      `The database user "${other.user}" may not switch to the role ar_app. As an administrator, run: GRANT ar_app TO "${other.user}";`,
    );
  });

  it("is refused at the start when the tables belong to somebody else", async () => {
    const other = await userWithDatabase("stranger");
    await admin(`GRANT ar_app TO ${other.user}`);
    await expect(
      openDb({ databaseUrl: urlFor(ADMIN_URL, user, { name: other.user, password: PASSWORD }) }),
    ).rejects.toThrow(
      `The tables of this database belong to "${user}", not to "${other.user}". Connect as their owner, or restore a backup into a database of "${other.user}".`,
    );
  });

  /** A migrated database of a new ordinary user. */
  async function migrated(name: string) {
    const other = await userWithDatabase(name);
    await admin(`GRANT ar_app TO ${other.user}`);
    await (await openDb({ databaseUrl: other.url })).close();
    return { ...other, asAdmin: urlFor(ADMIN_URL, other.user) };
  }

  it("is refused at the start when some tables belong to somebody else, whose rows it would not see", async () => {
    // What a version leaves that was started once with a superuser's URL.
    const other = await migrated("mixed");
    const adminUser = new URL(ADMIN_URL).username;
    await asAdministrator(other.asAdmin, [
      `ALTER TABLE plans OWNER TO "${adminUser}"`,
      `ALTER TABLE subscriptions OWNER TO "${adminUser}"`,
    ]);
    const refused = await openDb({ databaseUrl: other.url }).then(
      () => new Error("started"),
      (error: Error) => error,
    );
    const repair = `ALTER TABLE public.plans OWNER TO "${other.user}"; ALTER TABLE public.subscriptions OWNER TO "${other.user}";`;
    expect(refused.message).toBe(
      `Some tables of this database do not belong to "${other.user}", which would not see their rows. As an administrator, run: ${repair}`,
    );
    await asAdministrator(other.asAdmin, [repair]);
    await (await openDb({ databaseUrl: other.url })).close();
  });

  it("is refused at the start when requests are a member of the tables' owner, whoever the URL names", async () => {
    // The tables are a group's; the user and ar_app are both in it.
    const group = `${stem}_group`;
    const other = await migrated("in_group");
    await admin(`CREATE ROLE ${group} NOLOGIN`, `GRANT ${group} TO ${other.user}`, `GRANT ${group} TO ar_app`);
    created.roles.push(group);
    await asAdministrator(other.asAdmin, [`REASSIGN OWNED BY ${other.user} TO ${group}`]);
    const problem = `The role ar_app is a member of "${group}", which owns tables, so requests could see every Organization. As an administrator, run: REVOKE "${group}" FROM ar_app;`;
    try {
      await expect(openDb({ databaseUrl: other.url })).rejects.toThrow(problem);
      // A superuser's start is refused as well.
      await expect(openDb({ databaseUrl: other.asAdmin })).rejects.toThrow(problem);
      await admin(`REVOKE "${group}" FROM ar_app;`);
      const works = await openDb({ databaseUrl: other.url });
      await expectWorking(works);
      await works.close();
    } finally {
      await admin(`REVOKE ${group} FROM ar_app`);
      await asAdministrator(other.asAdmin, [`REASSIGN OWNED BY ${group} TO ${other.user}`]);
    }
  });

  it("is refused at the start when requests own the tables themselves", async () => {
    const other = await migrated("gave_tables");
    await asAdministrator(other.asAdmin, [`REASSIGN OWNED BY ${other.user} TO ar_app`]);
    try {
      await expect(openDb({ databaseUrl: other.url })).rejects.toThrow(
        `The role ar_app owns tables, so requests could see every Organization. As an administrator, run: REASSIGN OWNED BY ar_app TO "${other.user}";`,
      );
    } finally {
      await asAdministrator(other.asAdmin, [`REASSIGN OWNED BY ar_app TO ${other.user}`]);
    }
  });

  it("is refused at the start when requests would act with its own rights", async () => {
    const other = await userWithDatabase("given_away");
    await admin(`GRANT ${other.user} TO ar_app`);
    try {
      await expect(openDb({ databaseUrl: other.url })).rejects.toThrow(
        `The role ar_app is a member of "${other.user}", which owns tables, so requests could see every Organization. As an administrator, run: REVOKE "${other.user}" FROM ar_app;`,
      );
    } finally {
      await admin(`REVOKE ${other.user} FROM ar_app`);
    }
  });

  it("backs up its database, and another ordinary user restores it into theirs", async () => {
    const id = newId("org");
    await db.tx({ organizationId: id }, (q) =>
      q.query("INSERT INTO organizations (id, name) VALUES ($1, 'kept')", [id]),
    );
    const dir = mkdtempSync(join(tmpdir(), "ar-plain-backup-"));
    try {
      const keyDir = join(dir, "keys");
      mkdirSync(keyDir);
      writeFileSync(join(keyDir, SIGNING_KEY_FILE), "{}");
      backupServer({ url, keyDir, to: join(dir, "backup") });
      const other = await userWithDatabase("restorer");
      await admin(`GRANT ar_app TO ${other.user}`);
      await restoreServer({ url: other.url, keyDir: join(dir, "keys-2"), from: join(dir, "backup") });
      await restoreServer({ url: other.url, keyDir: join(dir, "keys-2"), from: join(dir, "backup"), force: true });
      const restored = await openDb({ databaseUrl: other.url });
      try {
        const { rows } = await restored.tx({ organizationId: id }, (q) => q.query("SELECT name FROM organizations"));
        expect(rows).toEqual([{ name: "kept" }]);
        await expectWorking(restored);
      } finally {
        await restored.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Slice 30d: the way back from an upgrade, for a user that owns the database and its tables but not the schema. The
  // next version is made up here: what it adds hangs on what the backup holds.
  it("a backup goes back over the database after the next upgrade", async () => {
    const { user, url } = await userWithDatabase("wayback");
    await admin(`GRANT ar_app TO ${user}`);
    const dir = mkdtempSync(join(tmpdir(), "ar-plain-wayback-"));
    try {
      const next = join(dir, "migrations");
      mkdirSync(next);
      for (const file of migrationFiles()) writeFileSync(join(next, file), migrationSql(file));
      writeFileSync(
        join(next, "9999_next.sql"),
        `CREATE TABLE next_things (organization_id text REFERENCES organizations (id), note text);
         CREATE FUNCTION next_note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.name := NEW.name || '!'; RETURN NEW; END $$;
         CREATE TRIGGER next_note BEFORE UPDATE ON organizations FOR EACH ROW EXECUTE FUNCTION next_note();`,
      );
      const id = newId("org");
      const before = await openDb({ databaseUrl: url });
      await before.tx({ organizationId: id }, (q) =>
        q.query("INSERT INTO organizations (id, name) VALUES ($1, 'kept')", [id]),
      );
      await before.close();
      const keyDir = join(dir, "keys");
      mkdirSync(keyDir);
      writeFileSync(join(keyDir, SIGNING_KEY_FILE), "{}");
      backupServer({ url, keyDir, to: join(dir, "backup") });

      const upgraded = await openServerDb({ url, migrationsDirectory: next });
      await upgraded.tx({ organizationId: id }, (q) => q.query("UPDATE organizations SET name = 'changed'"));
      await upgraded.owner((q) => q.query("INSERT INTO next_things VALUES ($1, 'new')", [id]));
      await upgraded.close();
      await restoreServer({ url, keyDir, from: join(dir, "backup"), force: true });

      const again = await openDb({ databaseUrl: url });
      try {
        const { rows } = await again.tx({ organizationId: id }, (q) => q.query("SELECT name FROM organizations"));
        expect(rows).toEqual([{ name: "kept" }]);
        const left = await again.owner((q) =>
          q.query("SELECT to_regclass('next_things') AS t, to_regproc('next_note') AS f"),
        );
        expect(left.rows).toEqual([{ t: null, f: null }]);
        await expectWorking(again);
      } finally {
        await again.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("restores its database although an administrator put an extension and default rights of their own into it", async () => {
    const { user, url } = await userWithDatabase("managed");
    await admin(`GRANT ar_app TO ${user}`);
    const inside = urlFor(ADMIN_URL, user);
    await asAdministrator(inside, [
      "CREATE EXTENSION pg_stat_statements",
      `CREATE ROLE ${user}_ro`,
      `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO ${user}_ro`,
    ]);
    created.roles.push(`${user}_ro`);
    const dir = mkdtempSync(join(tmpdir(), "ar-plain-managed-"));
    try {
      const own = await openDb({ databaseUrl: url });
      await own.close();
      const keyDir = join(dir, "keys");
      mkdirSync(keyDir);
      writeFileSync(join(keyDir, SIGNING_KEY_FILE), "{}");
      backupServer({ url, keyDir, to: join(dir, "backup") });
      await restoreServer({ url, keyDir, from: join(dir, "backup"), force: true });
      const empty = await userWithDatabase("managed_empty");
      await admin(`GRANT ar_app TO ${empty.user}`);
      await restoreServer({ url: empty.url, keyDir: join(dir, "keys-2"), from: join(dir, "backup") });
      for (const one of [url, empty.url]) {
        const again = await openDb({ databaseUrl: one });
        try {
          await expectWorking(again);
        } finally {
          await again.close();
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the tables at the head, on either backend", () => {
  it("bind the request role by row-level security, own nothing of it, and do not bind their owner", async () => {
    const db = await openDb();
    try {
      const { rows } = await db.owner((q) =>
        q.query<{ relname: string; forced: boolean; bound: boolean; mine: boolean; touched: boolean }>(
          `SELECT c.relname, c.relforcerowsecurity AS forced, c.relrowsecurity AS bound,
                  pg_get_userbyid(c.relowner) = current_user AS mine,
                  has_any_column_privilege('ar_app', c.oid, 'SELECT') OR has_any_column_privilege('ar_app', c.oid, 'INSERT')
                    OR has_any_column_privilege('ar_app', c.oid, 'UPDATE') OR has_table_privilege('ar_app', c.oid, 'DELETE') AS touched
             FROM pg_class c WHERE c.relkind IN ('r', 'p') AND c.relnamespace = 'public'::regnamespace ORDER BY 1`,
        ),
      );
      expect(rows.length).toBeGreaterThan(60);
      expect(rows.filter((row) => row.forced).map((row) => row.relname)).toEqual([]);
      expect(rows.filter((row) => !row.mine).map((row) => row.relname)).toEqual([]);
      // What a request can touch without a policy: nothing of a tenant's. A new name here needs that reason.
      expect(rows.filter((row) => row.touched && !row.bound).map((row) => row.relname)).toEqual([
        "advisories",
        "advisory_imports",
        "advisory_packages",
        "database_epoch",
        "plans",
        "schema_migrations",
      ]);
    } finally {
      await db.close();
    }
  });
});
