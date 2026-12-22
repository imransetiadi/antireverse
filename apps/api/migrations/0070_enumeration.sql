-- Slice 34 (D-288): the `enumeration` rule. Its Incident is about a network, and each of its Detections names the route
-- that was walked. Runs once, as the owner of the database, inside one transaction.

ALTER TABLE incidents DROP CONSTRAINT incidents_rule_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration'));
ALTER TABLE detections DROP CONSTRAINT detections_rule_check;
ALTER TABLE detections ADD CONSTRAINT detections_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration'));

-- `incidents_wave_check` already holds the Incident to no route, and the clone checks both to a network (their ELSE
-- branches).
ALTER TABLE detections DROP CONSTRAINT detections_wave_check;
ALTER TABLE detections ADD CONSTRAINT detections_wave_check
  CHECK (CASE WHEN rule = 'distributed-stuffing' THEN route IS NOT NULL AND networks IS NOT NULL
              WHEN rule = 'enumeration' THEN route IS NOT NULL AND networks IS NULL
              ELSE route IS NULL AND networks IS NULL END);
