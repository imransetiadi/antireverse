// The role every request runs as, on a PostgreSQL server (slice 28h). The database user of `AR_DATABASE_URL` owns the
// tables and may be an ordinary one, as managed services give: this makes the role where that user may, and refuses to
// start, naming the statement an administrator runs, where the tenants would not be kept apart or nothing would work.
import type pg from "pg";

export const REQUEST_ROLE = "ar_app";

const MAKE_ROLE = `CREATE ROLE ${REQUEST_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`;
/**
 * Makes the role unless the server has it. The look comes first: a user that may not create roles is refused even where
 * the role exists. The handler is for two databases that start at the same moment: a role belongs to the whole server.
 */
export const MAKE_ROLE_ONCE = `DO $role$ BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '${REQUEST_ROLE}') THEN ${MAKE_ROLE}; END IF; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $role$;`;

const INSUFFICIENT_PRIVILEGE = "42501";
const quoted = (name: string) => `"${name.replaceAll('"', '""')}"`;
const byAdministrator = (problem: string, statements: string) =>
  new Error(`${problem} As an administrator, run: ${statements}`);

/** Before the migrations: the role exists, is bound by row-level security, and the user may switch to it. */
export async function prepareRequestRole(client: pg.ClientBase): Promise<void> {
  const one = async <T>(sql: string) => (await client.query(sql)).rows[0] as T | undefined;
  const me = (await one<{ name: string; superuser: boolean; creates: boolean }>(
    "SELECT rolname AS name, rolsuper AS superuser, rolsuper OR rolcreaterole AS creates FROM pg_roles WHERE rolname = current_user",
  )) as { name: string; superuser: boolean; creates: boolean };
  const grant = `GRANT ${REQUEST_ROLE} TO ${quoted(me.name)};`;

  const role = () =>
    one<{ unbound: boolean; mine: boolean }>(
      `SELECT rolsuper OR rolbypassrls AS unbound, pg_has_role(oid, current_user, 'MEMBER') AS mine
         FROM pg_roles WHERE rolname = '${REQUEST_ROLE}'`,
    );
  let found = await role();
  if (!found) {
    if (!me.creates)
      throw byAdministrator(
        `The database user ${quoted(me.name)} may not create the role ${REQUEST_ROLE}.`,
        `CREATE ROLE ${REQUEST_ROLE} NOLOGIN; ${grant}`,
      );
    await client.query(MAKE_ROLE_ONCE);
    found = await role();
  }
  if (found?.unbound)
    throw byAdministrator(
      `The role ${REQUEST_ROLE} is not bound by row-level security.`,
      `ALTER ROLE ${REQUEST_ROLE} NOSUPERUSER NOBYPASSRLS;`,
    );
  // The owner of a table is exempt from its policies, and so is every role that is a member of the owner.
  if (found?.mine)
    throw byAdministrator(
      `The role ${REQUEST_ROLE} has the rights of the database user ${quoted(me.name)}, so requests would see every Organization.`,
      `REVOKE ${quoted(me.name)} FROM ${REQUEST_ROLE};`,
    );

  const owner = await one<{ name: string; ok: boolean }>(
    `SELECT pg_get_userbyid(relowner) AS name, pg_has_role(current_user, relowner, 'USAGE') AS ok
       FROM pg_class WHERE oid = to_regclass('public.schema_migrations')`,
  );
  if (owner && !owner.ok && !me.superuser)
    throw new Error(
      `The tables of this database belong to ${quoted(owner.name)}, not to ${quoted(me.name)}. Connect as their owner, or restore a backup into a database of ${quoted(me.name)}.`,
    );

  if (await maySwitch(client)) return;
  // Whoever creates a role may grant it, also to themselves; PostgreSQL 16 no longer does that on its own.
  await client.query(grant).catch(() => {});
  if (await maySwitch(client)) return;
  throw byAdministrator(`The database user ${quoted(me.name)} may not switch to the role ${REQUEST_ROLE}.`, grant);
}

/** Tried, not looked up: the privilege that decides it has another name before PostgreSQL 16. */
async function maySwitch(client: pg.ClientBase): Promise<boolean> {
  await client.query("BEGIN");
  try {
    await client.query(`SET LOCAL ROLE ${REQUEST_ROLE}`);
    return true;
  } catch (error) {
    if ((error as { code?: string }).code === INSUFFICIENT_PRIVILEGE) return false;
    throw error;
  } finally {
    await client.query("ROLLBACK");
  }
}
