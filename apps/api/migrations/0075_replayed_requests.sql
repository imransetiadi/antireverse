-- Slice 41 (D-295): the `replayed-request` rule. Its Incident is about the route to which copies of signed requests were
-- sent, without a network; its Detections name the route, and the network where Shield knew the address. Runs once, as
-- the owner of the database, inside one transaction.

ALTER TABLE incidents DROP CONSTRAINT incidents_rule_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping',
    'fake-accounts', 'replayed-request'));
ALTER TABLE detections DROP CONSTRAINT detections_rule_check;
ALTER TABLE detections ADD CONSTRAINT detections_rule_check
  CHECK (rule IN ('blocked-burst', 'failed-signin-burst', 'canary-touched', 'clone-origin', 'vulnerable-component',
    'exploit-attempt', 'credential-stuffing', 'tampered-build', 'distributed-stuffing', 'enumeration', 'scraping',
    'fake-accounts', 'replayed-request'));

ALTER TABLE incidents DROP CONSTRAINT incidents_clone_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_clone_check
  CHECK (CASE WHEN rule = 'clone-origin' THEN origin IS NOT NULL AND ip_prefix IS NULL
              WHEN rule IN ('vulnerable-component', 'exploit-attempt', 'tampered-build', 'distributed-stuffing',
                'replayed-request') THEN origin IS NULL AND ip_prefix IS NULL
              WHEN rule = 'fake-accounts' THEN origin IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE detections DROP CONSTRAINT detections_clone_check;
ALTER TABLE detections ADD CONSTRAINT detections_clone_check
  CHECK (CASE WHEN rule IN ('clone-origin', 'tampered-build') THEN origin IS NOT NULL
              WHEN rule IN ('vulnerable-component', 'distributed-stuffing') THEN origin IS NULL AND ip_prefix IS NULL
              WHEN rule IN ('exploit-attempt', 'fake-accounts', 'replayed-request') THEN origin IS NULL
              ELSE origin IS NULL AND ip_prefix IS NOT NULL END);
ALTER TABLE incidents DROP CONSTRAINT incidents_wave_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_wave_check
  CHECK (CASE WHEN rule = 'fake-accounts' THEN (route IS NULL) = (ip_prefix IS NOT NULL)
              ELSE (rule IN ('distributed-stuffing', 'replayed-request')) = (route IS NOT NULL) END);
ALTER TABLE detections DROP CONSTRAINT detections_wave_check;
ALTER TABLE detections ADD CONSTRAINT detections_wave_check
  CHECK (CASE WHEN rule = 'distributed-stuffing' THEN route IS NOT NULL AND networks IS NOT NULL
              WHEN rule = 'fake-accounts' THEN route IS NOT NULL AND (networks IS NULL) = (ip_prefix IS NOT NULL)
              WHEN rule IN ('enumeration', 'scraping', 'replayed-request') THEN route IS NOT NULL AND networks IS NULL
              ELSE route IS NULL AND networks IS NULL END);

-- The copies that count, and no other Event: few or none of all. Its condition is `REPLAY_SQL` of `detect/rules.ts`, and
-- a test holds the two together.
CREATE INDEX events_copies ON events (organization_id, app_id, environment, received_at)
  WHERE payload->'signature'->>'status' = 'replayed'
    AND (COALESCE((payload->'signature'->>'others_answered')::int, 0) >= 1
      OR COALESCE((payload->'signature'->>'copy')::int, 0) >= 10)
    AND NOT (payload->'decision'->>'containment_id' IS NOT NULL)
    AND NOT (payload->'decision'->>'patch_id' IS NOT NULL
      AND COALESCE(payload->'decision'->>'patch_body', 'checked') NOT IN ('unchecked', 'undecodable'));
