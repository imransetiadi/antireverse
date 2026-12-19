-- Slice 26a: roles per App.
--
-- A membership may now carry the role `member`: no access by itself. An Owner grants a member one App at a time, as
-- `admin` or `viewer`; a grant is a row of `app_grants`. Which routes a member may reach with a grant, and that a grant
-- is made only for a member whose role is `member` and for an App of the same Organization, are the API's (one gate
-- each, tested there); the table keeps the rows tenant-scoped and tidy: a grant ends with its membership and with its
-- App.

ALTER TABLE memberships DROP CONSTRAINT memberships_role_check,
  ADD CONSTRAINT memberships_role_check CHECK (role IN ('owner', 'admin', 'viewer', 'member'));

CREATE TABLE app_grants (
  organization_id text NOT NULL,
  user_id text NOT NULL,
  app_id text NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('admin', 'viewer')),
  granted_by text NOT NULL CHECK (granted_by ~ '^usr_[0-9a-f]{24}$'),
  created_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, user_id, app_id),
  FOREIGN KEY (organization_id, user_id) REFERENCES memberships (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX app_grants_by_app ON app_grants (app_id);
GRANT SELECT, INSERT, UPDATE, DELETE ON app_grants TO ar_app;
ALTER TABLE app_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY app_grants_tenant ON app_grants
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));
