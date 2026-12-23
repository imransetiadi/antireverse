-- Slice 37 (D-291): the `scraping` rule. As for `enumeration`, its Incident is about a network, and each of its
-- Detections names the route that was read. Runs once, as the owner of the database, inside one transaction.

ALTER TABLE incidents DROP CONSTRAINT incidents_rule_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping'));
ALTER TABLE detections DROP CONSTRAINT detections_rule_check;
ALTER TABLE detections ADD CONSTRAINT detections_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping'));

-- `incidents_wave_check` already holds the Incident to no route, and the clone checks both to a network (their ELSE
-- branches).
ALTER TABLE detections DROP CONSTRAINT detections_wave_check;
ALTER TABLE detections ADD CONSTRAINT detections_wave_check
  CHECK (CASE WHEN rule = 'distributed-stuffing' THEN route IS NOT NULL AND networks IS NOT NULL
              WHEN rule IN ('enumeration', 'scraping') THEN route IS NOT NULL AND networks IS NULL
              ELSE route IS NULL AND networks IS NULL END);

-- What the networks of a route got: for each hour of the clock the most different objects that one client of the network
-- had got within an hour. `scraping` compares with it. One row however often the network asks, and no matter of any
-- person: neither an address nor an actor hash. The Detector writes it as the request role; the retention job removes a
-- row after seven days.
CREATE TABLE route_reads (
  organization_id text NOT NULL REFERENCES organizations(id),
  app_id text NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  environment text NOT NULL CHECK (environment IN ('production', 'staging', 'development')),
  route text NOT NULL,
  hour timestamptz NOT NULL,
  ip_prefix text NOT NULL,
  objects integer NOT NULL CHECK (objects >= 0),
  -- In this order: the read of a route begins with its newest hour.
  PRIMARY KEY (organization_id, app_id, environment, route, hour, ip_prefix)
);
-- The retention job's question: which rows are too old. Over an expression, so that it cannot serve the read of a route: in
-- the order of `hour` alone PostgreSQL would go through the rows of all Organizations to find those of one.
CREATE INDEX route_reads_by_age ON route_reads ((hour AT TIME ZONE 'UTC'));
GRANT SELECT, INSERT, UPDATE ON route_reads TO ar_app;
ALTER TABLE route_reads ENABLE ROW LEVEL SECURITY;
CREATE POLICY route_reads_tenant ON route_reads
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));
