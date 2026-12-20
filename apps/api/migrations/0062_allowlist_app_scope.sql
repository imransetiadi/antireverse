-- Slice 26f1: an allowlist entry can be tagged to one App.
--
-- An entry without an App is the Organization's, as before: it reaches every App's Policy Bundle. An entry with an
-- App reaches that App's bundle only, and a Member with an admin grant on the App manages it. The same range may
-- appear once Organization-wide and once per App, but not twice in one scope. An entry ends with its App.

ALTER TABLE allowlist_entries ADD COLUMN app_id text REFERENCES apps(id) ON DELETE CASCADE;
ALTER TABLE allowlist_entries DROP CONSTRAINT allowlist_entries_organization_id_cidr_key;
CREATE UNIQUE INDEX allowlist_entries_org_cidr ON allowlist_entries (organization_id, cidr) WHERE app_id IS NULL;
CREATE UNIQUE INDEX allowlist_entries_app_cidr ON allowlist_entries (organization_id, app_id, cidr) WHERE app_id IS NOT NULL;
