-- Slice 56 (D-421): which versions of Shield an App Environment reports. Runs once, as the owner of the database, inside
-- one transaction. Every batch of Events names the version that sent it; until now nobody kept it, so the Console could
-- not say that an App runs a Shield with a known hole. The Events stored before do not know their version: a row comes
-- with the next batch.

-- At most ten rows per App Environment (`shield_version_seen`). No person's data.
CREATE TABLE shield_versions (
  organization_id text NOT NULL REFERENCES organizations(id),
  app_id text NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  environment text NOT NULL CHECK (environment IN ('production', 'staging', 'development')),
  -- Three plain numbers, as Shield is published (D-428): the Console names it in a warning, and the sender chose it.
  version text NOT NULL CHECK (version ~ '^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}$'),
  first_seen_at timestamptz NOT NULL,
  -- Written again only when it is ten minutes old: most batches write nothing.
  last_seen_at timestamptz NOT NULL CHECK (last_seen_at >= first_seen_at),
  PRIMARY KEY (organization_id, app_id, environment, version)
);
GRANT SELECT ON shield_versions TO ar_app;
ALTER TABLE shield_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY shield_versions_tenant ON shield_versions
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Called with each batch that stored something (`addRequests`), in its transaction. Definer, because the request role
-- only reads the table. The two numbers are `SHIELD_VERSION_LIMITS` of the protocol; a test holds them together.
CREATE FUNCTION shield_version_seen(p_app_id text, p_environment text, p_version text, p_at timestamptz)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  tenant text := NULLIF(current_setting('app.tenant_id', true), '');
BEGIN
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'shield version: no tenant' USING ERRCODE = '42501';
  END IF;
  IF p_at IS NULL THEN
    RAISE EXCEPTION 'shield version: no time' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM public.shield_versions v
      WHERE v.organization_id = tenant AND v.app_id = p_app_id AND v.environment = p_environment
        AND v.version = p_version AND v.first_seen_at <= p_at AND v.last_seen_at > p_at - interval '10 minutes') THEN
    RETURN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.apps a WHERE a.id = p_app_id AND a.organization_id = tenant) THEN
    RAISE EXCEPTION 'shield version: not an App of the tenant' USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.shield_versions AS v (organization_id, app_id, environment, version, first_seen_at, last_seen_at)
  VALUES (tenant, p_app_id, p_environment, p_version, p_at, p_at)
  ON CONFLICT (organization_id, app_id, environment, version) DO UPDATE
  SET first_seen_at = LEAST(v.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_at = GREATEST(v.last_seen_at, EXCLUDED.last_seen_at);
  -- Whoever holds the Shield key chooses the text: ten are kept, the one unseen for the longest goes first.
  DELETE FROM public.shield_versions v
  WHERE v.organization_id = tenant AND v.app_id = p_app_id AND v.environment = p_environment
    AND v.version IN (
      SELECT w.version FROM public.shield_versions w
      WHERE w.organization_id = tenant AND w.app_id = p_app_id AND w.environment = p_environment
      ORDER BY w.last_seen_at DESC, w.version DESC
      OFFSET 10);
END
$$;
REVOKE ALL ON FUNCTION shield_version_seen(text, text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION shield_version_seen(text, text, text, timestamptz) TO ar_app;
