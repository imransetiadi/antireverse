-- Slice 40 (D-294): the `fake-accounts` rule. Its Incident is about a network that makes many accounts, or, without a
-- network, about the sign-up route on which many networks make one each. Runs once, as the owner of the database, inside
-- one transaction.

ALTER TABLE incidents DROP CONSTRAINT incidents_rule_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping',
    'fake-accounts'));
ALTER TABLE detections DROP CONSTRAINT detections_rule_check;
ALTER TABLE detections ADD CONSTRAINT detections_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping',
    'fake-accounts'));

-- Either a network or a route, never both and never neither; a Detection always names its route.
ALTER TABLE incidents DROP CONSTRAINT incidents_clone_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_clone_check
  CHECK (CASE WHEN rule = 'clone-origin' THEN origin IS NOT NULL AND ip_prefix IS NULL
              WHEN rule IN ('vulnerable-component', 'exploit-attempt', 'tampered-build', 'distributed-stuffing')
                THEN origin IS NULL AND ip_prefix IS NULL
              WHEN rule = 'fake-accounts' THEN origin IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE detections DROP CONSTRAINT detections_clone_check;
ALTER TABLE detections ADD CONSTRAINT detections_clone_check
  CHECK (CASE WHEN rule IN ('clone-origin', 'tampered-build') THEN origin IS NOT NULL
              WHEN rule IN ('vulnerable-component', 'distributed-stuffing') THEN origin IS NULL AND ip_prefix IS NULL
              WHEN rule IN ('exploit-attempt', 'fake-accounts') THEN origin IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE incidents DROP CONSTRAINT incidents_wave_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_wave_check
  CHECK (CASE WHEN rule = 'fake-accounts' THEN (route IS NULL) = (ip_prefix IS NOT NULL)
              ELSE (rule = 'distributed-stuffing') = (route IS NOT NULL) END);
ALTER TABLE detections DROP CONSTRAINT detections_wave_check;
ALTER TABLE detections ADD CONSTRAINT detections_wave_check
  CHECK (CASE WHEN rule = 'distributed-stuffing' THEN route IS NOT NULL AND networks IS NOT NULL
              WHEN rule = 'fake-accounts' THEN route IS NOT NULL AND (networks IS NULL) = (ip_prefix IS NOT NULL)
              WHEN rule IN ('enumeration', 'scraping') THEN route IS NOT NULL AND networks IS NULL
              ELSE route IS NULL AND networks IS NULL END);

-- The Events that made an account, and no other: a few of all. Its condition is `SIGN_UP_SQL` of `detect/rules.ts`, and a
-- test holds the two together: another name for a sign-up route needs an index made anew. Row-level security keeps
-- PostgreSQL from using an index for a condition on a part of the payload, but not from using an index that has it as its own.
CREATE INDEX events_sign_ups ON events (organization_id, app_id, environment, received_at)
  WHERE payload->'request'->>'method' = 'POST' AND payload->'request'->>'status' ~ '^[23]'
    AND translate(payload->'request'->>'route', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ-_', 'abcdefghijklmnopqrstuvwxyz')
      ~ '(^|/)(register|registrations?|signups?|(create|new)(account|user)|(accounts?|users?)(/(create|new))?)/?$';
