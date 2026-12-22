-- Slice 33b (D-284): the `distributed-stuffing` rule. Its Incident is about a sign-in route of an App Environment, not
-- about a network. Runs once, as the owner of the database, inside one transaction.

-- The sign-in route, as "METHOD /route/template"; null for every other rule. A Detection also says from how many
-- different networks sign-ins were refused.
ALTER TABLE incidents ADD COLUMN route text CHECK (char_length(route) BETWEEN 1 AND 273);
ALTER TABLE detections
  ADD COLUMN route text CHECK (char_length(route) BETWEEN 1 AND 273),
  ADD COLUMN networks integer CHECK (networks >= 0);

ALTER TABLE incidents DROP CONSTRAINT incidents_rule_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing'));
ALTER TABLE detections DROP CONSTRAINT detections_rule_check;
ALTER TABLE detections ADD CONSTRAINT detections_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing'));

-- Neither an origin nor a prefix. `incidents_canary_check` and the advisory checks already hold the new rule to no
-- Canary, Build or advisory (their ELSE branches).
ALTER TABLE incidents DROP CONSTRAINT incidents_clone_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_clone_check
  CHECK (CASE WHEN rule = 'clone-origin' THEN origin IS NOT NULL AND ip_prefix IS NULL
              WHEN rule IN ('vulnerable-component', 'exploit-attempt', 'tampered-build', 'distributed-stuffing')
                THEN origin IS NULL AND ip_prefix IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE detections DROP CONSTRAINT detections_clone_check;
ALTER TABLE detections ADD CONSTRAINT detections_clone_check
  CHECK (CASE WHEN rule IN ('clone-origin', 'tampered-build') THEN origin IS NOT NULL
              WHEN rule IN ('vulnerable-component', 'distributed-stuffing') THEN origin IS NULL AND ip_prefix IS NULL
              WHEN rule = 'exploit-attempt' THEN origin IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE incidents ADD CONSTRAINT incidents_wave_check
  CHECK ((rule = 'distributed-stuffing') = (route IS NOT NULL));
ALTER TABLE detections ADD CONSTRAINT detections_wave_check
  CHECK ((rule = 'distributed-stuffing') = (route IS NOT NULL) AND (route IS NULL) = (networks IS NULL));

-- The rule asks which earlier times a Detection of the route covers.
CREATE INDEX detections_of_route ON detections (organization_id, app_id, environment, route, detected_at)
  WHERE route IS NOT NULL;

-- One open or acknowledged Incident per group (0038), of which the route is now a part.
DROP INDEX incidents_active_group;
CREATE UNIQUE INDEX incidents_active_group
  ON incidents (organization_id, app_id, environment, rule, COALESCE(canary_id, ''), COALESCE(origin, ''),
    COALESCE(advisory_id, ''), COALESCE(ip_prefix, ''),
    (CASE WHEN rule = 'tampered-build' THEN build_id ELSE '' END), COALESCE(route, ''))
  WHERE status IN ('open', 'acknowledged');
