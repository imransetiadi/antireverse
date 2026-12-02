-- Slice 15b, step C second review. Runs once, as the owner of the database, inside one transaction.
--
-- - `prove_spend.anomaly` gains `answer`: the provider answered with content the request cannot honestly return
--   (a block type or member outside the broker's allow-list). The call was sent: it stays charged at its reservation.
-- - `prove_model_events`: the history of the model engine's switches — every trip and every clearing of one, every
--   disabling and enabling of model spending — with when and why. Until now the switch row kept only the LAST time
--   and reason: clearing an anomaly overwrote why it had tripped. The operator's table (no Organization in it; no
--   operator audit chain exists): append-only, whoever writes; reached through the functions only; shown on `/ops`.

ALTER TABLE prove_spend DROP CONSTRAINT prove_spend_anomaly_check;
ALTER TABLE prove_spend ADD CONSTRAINT prove_spend_anomaly_check
  CHECK (anomaly IN ('missing', 'malformed', 'over_bound', 'unpriced', 'served_model', 'answer'));

CREATE TABLE prove_model_events (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL,
  kind text NOT NULL CHECK (kind IN ('trip', 'clear', 'disable', 'enable')),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500)
);
REVOKE ALL ON prove_model_events FROM PUBLIC;

CREATE FUNCTION prove_model_events_final() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'the history of the model switches is append-only' USING ERRCODE = '23514';
END
$$;
CREATE TRIGGER prove_model_events_final BEFORE UPDATE OR DELETE ON prove_model_events
  FOR EACH ROW EXECUTE FUNCTION prove_model_events_final();

-- What the switch row holds of the past, carried over: a trip and a disabling that are in force.
INSERT INTO prove_model_events (at, kind, reason)
SELECT COALESCE(s.model_tripped_at, now()), 'trip', COALESCE(s.model_trip_reason, 'recorded before the history existed')
FROM prove_switch s WHERE s.model_tripped;
INSERT INTO prove_model_events (at, kind, reason)
SELECT COALESCE(s.model_changed_at, now()), 'disable', COALESCE(s.model_reason, 'recorded before the history existed')
FROM prove_switch s WHERE s.model_disabled;

CREATE OR REPLACE FUNCTION prove_model_switch_set(p_disabled boolean, p_at timestamptz, p_reason text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_was boolean;
BEGIN
  SELECT s.model_disabled INTO v_was FROM public.prove_switch s FOR UPDATE;
  UPDATE public.prove_switch SET model_disabled = p_disabled, model_changed_at = p_at, model_reason = p_reason;
  -- Every request of the operator's is kept, also one that changes nothing.
  INSERT INTO public.prove_model_events (at, kind, reason)
  VALUES (p_at, CASE WHEN p_disabled THEN 'disable' ELSE 'enable' END, p_reason);
  RETURN v_was IS DISTINCT FROM p_disabled;
END
$$;

CREATE OR REPLACE FUNCTION prove_model_trip_set(p_tripped boolean, p_at timestamptz, p_reason text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_was boolean;
BEGIN
  SELECT s.model_tripped INTO v_was FROM public.prove_switch s FOR UPDATE;
  -- The switch row keeps why it TRIPPED: clearing it changes the flag, not that record.
  IF p_tripped THEN
    UPDATE public.prove_switch SET model_tripped = true, model_tripped_at = p_at, model_trip_reason = p_reason;
  ELSE
    UPDATE public.prove_switch SET model_tripped = false;
  END IF;
  INSERT INTO public.prove_model_events (at, kind, reason)
  VALUES (p_at, CASE WHEN p_tripped THEN 'trip' ELSE 'clear' END, p_reason);
  RETURN v_was IS DISTINCT FROM p_tripped;
END
$$;

-- The last events, newest first: for the operator's page.
CREATE FUNCTION prove_model_events_recent(p_limit integer)
RETURNS TABLE (at timestamptz, kind text, reason text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT e.at, e.kind, e.reason FROM public.prove_model_events e
  ORDER BY e.seq DESC LIMIT LEAST(GREATEST(p_limit, 0), 50)
$$;
REVOKE ALL ON FUNCTION prove_model_events_recent(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_model_events_recent(integer) TO ar_app;
