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

-- What the clients of a route got, the newest first: `scraping` reads it to say what is usual there. The route stands in a
-- column of its own, written with the Event (`givenRoute`), and is null for every Event that the rule does not count. Under
-- row-level security PostgreSQL uses no index for a condition on an expression of the payload: `->>` is not leakproof.
ALTER TABLE events ADD COLUMN given_route text;
CREATE INDEX events_given ON events (organization_id, app_id, environment, given_route, received_at DESC)
  WHERE given_route IS NOT NULL;
