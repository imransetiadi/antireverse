-- Slice 39 (D-293): the first Event of an App Environment is recorded in `setup_milestones` when it is stored.
--
-- The set-up page asked the Events for it. The index by time of receipt (`events_recent`) does not know the Environment,
-- so for one that was first used late the page read all that the App's other Environments got before it, every five
-- seconds while it was open. The record is read by its key.

-- Called with each batch that stored something (`addRequests`), in its transaction. Definer, because the request role
-- only reads the record. It writes the first time, and again only for an earlier receipt (a process whose clock is
-- behind).
CREATE FUNCTION setup_first_event(p_app_id text, p_environment text, p_at timestamptz)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  tenant text := NULLIF(current_setting('app.tenant_id', true), '');
BEGIN
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'set-up: no tenant' USING ERRCODE = '42501';
  END IF;
  IF p_at IS NULL THEN
    RAISE EXCEPTION 'set-up: no time' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM public.setup_milestones m
      WHERE m.organization_id = tenant AND m.app_id = p_app_id AND m.environment = p_environment
        AND m.shield_first_at <= p_at) THEN
    RETURN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.apps a WHERE a.id = p_app_id AND a.organization_id = tenant) THEN
    RAISE EXCEPTION 'set-up: not an App of the tenant' USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.setup_milestones AS m (organization_id, app_id, environment, shield_first_at)
  VALUES (tenant, p_app_id, p_environment, p_at)
  ON CONFLICT (organization_id, app_id, environment) DO UPDATE
  SET shield_first_at = LEAST(m.shield_first_at, EXCLUDED.shield_first_at);
END
$$;
REVOKE ALL ON FUNCTION setup_first_event(text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION setup_first_event(text, text, timestamptz) TO ar_app;

-- The Events stored before this version. An earlier instant that the retention sweep or an erasure kept stays.
INSERT INTO setup_milestones AS m (organization_id, app_id, environment, shield_first_at)
SELECT e.organization_id, e.app_id, e.environment, min(e.received_at)
FROM events e
JOIN apps a ON a.id = e.app_id AND a.organization_id = e.organization_id
GROUP BY e.organization_id, e.app_id, e.environment
ON CONFLICT (organization_id, app_id, environment) DO UPDATE
SET shield_first_at = LEAST(m.shield_first_at, EXCLUDED.shield_first_at);
