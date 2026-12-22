-- Slice 28h: the API on a PostgreSQL server as an ordinary user, neither a superuser nor one with BYPASSRLS.
--
-- Until now every tenant table FORCEd row-level security on its own owner. That did nothing while the owner was a
-- superuser (which no policy binds), and with any other owner it hid every row from the work that is the owner's: the
-- lookup of a key before its tenant is known, the retention sweep, health and usage. Without FORCE, PostgreSQL's own
-- rule holds: the owner is exempt, everybody else is bound. Requests are everybody else: they run as ar_app, which
-- owns no table, has no BYPASSRLS and keeps exactly the policies it had. src/db/request-role.ts checks that at start.
--
-- A new tenant table gets ENABLE ROW LEVEL SECURITY and a policy, and no FORCE (server-plain-user.test.ts).
DO $$
DECLARE
  tenant_table regclass;
BEGIN
  FOR tenant_table IN
    SELECT c.oid::regclass FROM pg_class c
     WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND c.relforcerowsecurity
     ORDER BY c.relname
  LOOP
    EXECUTE format('ALTER TABLE %s NO FORCE ROW LEVEL SECURITY', tenant_table);
  END LOOP;
END $$;
