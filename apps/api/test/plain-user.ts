import pg from "pg";

// Slice 28h: an ordinary user of a PostgreSQL server, as managed services give one: no superuser, no way around
// row-level security, no right to create roles. The tests that run on a server own their databases as this user, so a
// statement that only a superuser may run fails there (PGlite's user is a superuser, so the same tests cover that too).
const USER = "ar_test_plain";
const PASSWORD = "plain";

/** Runs statements one by one on a connection of the administrator's, to the database the URL names. */
export async function asAdministrator(adminUrl: string, statements: readonly string[]): Promise<void> {
  const client = new pg.Client({ connectionString: adminUrl });
  await client.connect();
  try {
    for (const sql of statements) await client.query(sql);
  } finally {
    await client.end();
  }
}

/** The URL of `database` on the server of `adminUrl`, for `user` (default: the administrator). */
export function urlFor(adminUrl: string, database: string, user?: { name: string; password: string }): string {
  const url = new URL(adminUrl);
  url.pathname = `/${database}`;
  if (user) {
    url.username = user.name;
    url.password = user.password;
  }
  return url.toString();
}

/** SQL that makes a role unless it is there; several test workers may do it at once. */
export const createRole = (name: string, attributes: string): string =>
  `DO $$ BEGIN CREATE ROLE ${name} ${attributes}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$`;

/** Makes `database`, owned by the ordinary user, as an administrator would prepare it. Returns that user's URL. */
export async function createPlainDatabase(adminUrl: string, database: string): Promise<string> {
  await asAdministrator(adminUrl, [
    // One worker at a time: two grants of one role at the same moment fail with "tuple concurrently updated".
    "SELECT pg_advisory_lock(28008)",
    createRole("ar_app", "NOLOGIN"),
    createRole(USER, `LOGIN PASSWORD '${PASSWORD}'`),
    `GRANT ar_app TO ${USER}`,
    "SELECT pg_advisory_unlock(28008)",
    `CREATE DATABASE ${database} OWNER ${USER}`,
  ]);
  return urlFor(adminUrl, database, { name: USER, password: PASSWORD });
}
