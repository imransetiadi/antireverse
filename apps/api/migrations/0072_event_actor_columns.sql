-- Slice 38 (D-292): the network and the client of an Event in columns of their own. Runs once, as the owner of the
-- database, inside one transaction; it rewrites `events` (6.6 seconds for 400,000 of them on PostgreSQL 16), and nobody
-- reads or writes the table meanwhile. It needs free disk space of about what the table and its indexes hold.
--
-- Until now three indexes stood over `payload->'actor'->>…`. No request was served by that part of them: under row-level
-- security PostgreSQL uses no index for a condition whose operator is not leakproof, and `->>` is not. It read all Events of
-- the App, or the whole table, for the evidence of one Incident. A plan made as the owner showed the index all the same. The equality of
-- text is leakproof, so a condition on a column finds its index.
--
-- PostgreSQL derives both from the payload, also for the Events stored before: no writer can forget them, or say another.

ALTER TABLE events
  ADD COLUMN ip_prefix text GENERATED ALWAYS AS (payload->'actor'->>'ip_prefix') STORED,
  ADD COLUMN ip_hash text GENERATED ALWAYS AS (payload->'actor'->>'ip_hash') STORED;

DROP INDEX events_by_prefix, events_by_actor_hash, events_by_subject;
-- The evidence of an Incident is of one network and a span of time.
CREATE INDEX events_by_network ON events (organization_id, app_id, environment, ip_prefix, ts);
-- What a client did (App, Environment and time), and what is held of a data subject (its hash alone).
CREATE INDEX events_by_client ON events (organization_id, ip_hash, app_id, environment, ts) WHERE ip_hash IS NOT NULL;

-- Subject erasure (0035), unchanged but for the column.
CREATE OR REPLACE FUNCTION subject_erase(p_ip_hash text, p_at timestamptz)
RETURNS TABLE (events_erased integer, containments_erased integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  tenant text := NULLIF(current_setting('app.tenant_id', true), '');
  e integer;
  k integer;
BEGIN
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'subject erase: no tenant' USING ERRCODE = '42501';
  END IF;
  IF p_ip_hash IS NULL OR p_ip_hash !~ '^iph_[0-9a-f]{32}$' THEN
    RAISE EXCEPTION 'subject erase: not an actor hash' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.setup_milestones AS m (organization_id, app_id, environment, shield_first_at, guard_first_at)
  SELECT ev.organization_id, ev.app_id, ev.environment, min(ev.received_at),
    min(ev.received_at) FILTER (WHERE ev.payload->'attestation'->>'status' = 'valid')
  FROM public.events ev
  JOIN public.apps a ON a.id = ev.app_id AND a.organization_id = ev.organization_id
  WHERE ev.organization_id = tenant AND ev.ip_hash = p_ip_hash
  GROUP BY ev.organization_id, ev.app_id, ev.environment
  ON CONFLICT (organization_id, app_id, environment) DO UPDATE
  SET shield_first_at = LEAST(m.shield_first_at, EXCLUDED.shield_first_at),
    guard_first_at = LEAST(m.guard_first_at, EXCLUDED.guard_first_at);
  WITH gone AS (
    DELETE FROM public.events ev
    WHERE ev.organization_id = tenant AND ev.ip_hash = p_ip_hash
    RETURNING 1
  ) SELECT count(*)::integer INTO e FROM gone;
  WITH gone AS (
    DELETE FROM public.containments c
    WHERE c.organization_id = tenant AND c.ip_hash = p_ip_hash
      AND (c.lifted_at IS NOT NULL OR c.expires_at <= p_at)
    RETURNING 1
  ) SELECT count(*)::integer INTO k FROM gone;
  RETURN QUERY SELECT e, k;
END
$$;
