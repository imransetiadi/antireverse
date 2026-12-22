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
/** One boolean: the server has the role, or this user may make it. */
export const ROLE_WITHIN_REACH =
  "SELECT rolsuper OR rolcreaterole OR EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ar_app') FROM pg_catalog.pg_roles WHERE rolname = current_user";

const INSUFFICIENT_PRIVILEGE = "42501";
const quoted = (name: string) => `"${name.replaceAll('"', '""')}"`;
const askAdministrator = (problem: string, statements: string) => `${problem} As an administrator, run: ${statements}`;
const grantTo = (user: string) => `GRANT ${REQUEST_ROLE} TO ${quoted(user)};`;

export const mayNotCreateRole = (user: string): string =>
  askAdministrator(
    `The database user ${quoted(user)} may not create the role ${REQUEST_ROLE}.`,
    `CREATE ROLE ${REQUEST_ROLE} NOLOGIN; ${grantTo(user)}`,
  );

/** The tables of the database (one of its own, OPERATION.md §10), without those an extension brings. */
const TABLES = `SELECT c.relname, c.relowner FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')`;

/** Before the migrations: the role exists, is bound by the policies of every table, and the user may switch to it. */
export async function prepareRequestRole(client: pg.ClientBase): Promise<void> {
  const all = async <T>(sql: string) => (await client.query(sql)).rows as T[];
  const [me] = await all<{ name: string; reach: boolean }>(
    `SELECT current_user AS name, (${ROLE_WITHIN_REACH}) AS reach`,
  );
  if (!me) throw new Error("The database did not say who its user is.");
  if (me.name === REQUEST_ROLE)
    throw new Error(
      `The database user is ${REQUEST_ROLE}, the role of requests. Connect as the owner of the database.`,
    );
  if (!me.reach) throw new Error(mayNotCreateRole(me.name));
  await client.query(MAKE_ROLE_ONCE);

  const [role] = await all<{ unbound: boolean }>(
    `SELECT rolsuper OR rolbypassrls AS unbound FROM pg_roles WHERE rolname = '${REQUEST_ROLE}'`,
  );
  if (role?.unbound)
    throw new Error(
      askAdministrator(
        `The role ${REQUEST_ROLE} is not bound by row-level security.`,
        `ALTER ROLE ${REQUEST_ROLE} NOSUPERUSER NOBYPASSRLS;`,
      ),
    );
  await checkOwners(all, me.name);

  if (await maySwitch(client)) return;
  // Whoever creates a role may grant it, also to themselves; PostgreSQL 16 no longer does that on its own.
  const cause = await client.query(grantTo(me.name)).then(
    () => undefined,
    (error: unknown) => error,
  );
  if (await maySwitch(client)) return;
  throw new Error(
    askAdministrator(
      `The database user ${quoted(me.name)} may not switch to the role ${REQUEST_ROLE}.`,
      grantTo(me.name),
    ),
    { cause },
  );
}

/**
 * PostgreSQL exempts the owner of a table from its policies, and every role that is a member of that owner. So requests
 * must be neither for any table, and the user must be one of them for every table: work that spans Organizations is its,
 * and a table it does not own would look empty to it. (A membership without INHERIT and SET gives nothing, and is
 * refused all the same: it can be changed without the API noticing.)
 */
async function checkOwners(all: <T>(sql: string) => Promise<T[]>, user: string): Promise<void> {
  const exempt = await all<{ owner: string; through: string[] }>(
    `SELECT pg_get_userbyid(o.id) AS owner,
            ARRAY(SELECT pg_get_userbyid(m.roleid)::text FROM pg_auth_members m
                   WHERE m.member = '${REQUEST_ROLE}'::regrole AND pg_has_role(m.roleid, o.id, 'MEMBER') ORDER BY 1) AS through
       FROM (SELECT relowner AS id FROM (${TABLES}) t UNION SELECT oid FROM pg_roles WHERE rolname = current_user) o
      WHERE pg_has_role('${REQUEST_ROLE}', o.id, 'MEMBER') ORDER BY 1`,
  );
  const [first] = exempt;
  if (first?.owner === REQUEST_ROLE)
    throw new Error(
      askAdministrator(
        `The role ${REQUEST_ROLE} owns tables, so requests could see every Organization.`,
        `REASSIGN OWNED BY ${REQUEST_ROLE} TO ${quoted(user)};`,
      ),
    );
  if (first)
    throw new Error(
      askAdministrator(
        `The role ${REQUEST_ROLE} is a member of ${quoted(first.owner)}, which owns tables, so requests could see every Organization.`,
        first.through.map((name) => `REVOKE ${quoted(name)} FROM ${REQUEST_ROLE};`).join(" "),
      ),
    );

  const tables = await all<{ name: string; owner: string; mine: boolean }>(
    `SELECT quote_ident(relname) AS name, pg_get_userbyid(relowner) AS owner,
            pg_has_role(current_user, relowner, 'USAGE') AS mine FROM (${TABLES}) t ORDER BY relname`,
  );
  const others = tables.filter((table) => !table.mine);
  if (others.length === 0) return;
  const owners = new Set(others.map((table) => table.owner));
  if (others.length === tables.length && owners.size === 1)
    throw new Error(
      `The tables of this database belong to ${quoted(others[0]?.owner ?? "")}, not to ${quoted(user)}. Connect as their owner, or restore a backup into a database of ${quoted(user)}.`,
    );
  throw new Error(
    askAdministrator(
      `Some tables of this database do not belong to ${quoted(user)}, which would not see their rows.`,
      others.map((table) => `ALTER TABLE public.${table.name} OWNER TO ${quoted(user)};`).join(" "),
    ),
  );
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
