-- Slice 24c2: the API keys page. Admin keys gain a name, an optional expiry and who made and revoked them. A key made
-- before this slice has none of them (name NULL, never expires). `created_by` and `revoked_by` name a member (`usr_…`);
-- a key made at Organization creation has no creator recorded.

ALTER TABLE api_keys
  ADD COLUMN name text CHECK (name IS NULL OR char_length(name) BETWEEN 1 AND 64),
  ADD COLUMN expires_at timestamptz,
  ADD COLUMN created_by text CHECK (created_by IS NULL OR created_by ~ '^usr_[0-9a-f]{24}$'),
  ADD COLUMN revoked_by text CHECK (revoked_by IS NULL OR revoked_by ~ '^usr_[0-9a-f]{24}$');

-- The lookup that authenticates a key, now judged by the time it is given (the API's clock): a key past its expiry is
-- refused as a revoked one is. The one-argument form stays, and answers for the database's own clock.
CREATE FUNCTION auth_lookup_key(p_hash text, p_now timestamptz)
RETURNS TABLE (key_id text, organization_id text, kind text, app_id text, environment text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT k.id, k.organization_id, k.kind, k.app_id, k.environment
  FROM public.api_keys k
  WHERE k.key_hash = p_hash AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > p_now)
$$;
REVOKE ALL ON FUNCTION auth_lookup_key(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup_key(text, timestamptz) TO ar_app;

CREATE OR REPLACE FUNCTION auth_lookup_key(p_hash text)
RETURNS TABLE (key_id text, organization_id text, kind text, app_id text, environment text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT k.id, k.organization_id, k.kind, k.app_id, k.environment
  FROM public.api_keys k
  WHERE k.key_hash = p_hash AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
$$;
