-- Slice 15b, step C: what a model Campaign costs, and the caps it cannot pass. Runs once, as the owner of the
-- database, inside one transaction. Money is bigint micro-dollars; nothing here is a float.
--
-- The caps are the OPERATOR's: one budget for the deployment, across every Organization — for one Campaign, for one
-- calendar month (UTC) and for the lifetime of the deployment (it never resets). Everything here is the operator's:
--
-- - `prove_switch` (the 15a switch row) gains the model switch, the anomaly trip and the three caps. The caps are
--   written by the database owner when the API starts (from its configuration) and by nothing else: the request
--   role has no way to raise one — the reserve function takes no cap.
-- - `prove_spend_months`: one row per calendar month with what is charged in it. No Organization is in it, and it
--   does not fall when an Organization's rows are deleted — its calls were still paid for. The lifetime figure is
--   the sum of the months.
-- - `prove_spend`: one row per model call of a Campaign: what was reserved before the call, what is charged, the
--   tokens the provider reported, the model and the date of its price. The operator's accounting: `org_id`, not
--   `organization_id` — it is not exported and the request role cannot read it. A tenant is shown what its own
--   Campaign cost, in cents, through `prove_spend_campaign`. The rows go with their Campaign (cascade).
--
-- A call's row is written `reserved`, charged in full, BEFORE the call — in one transaction that holds the lock of
-- the switch row and of the Campaign's row, so that two Campaigns cannot both take the last remainder and an end
-- cannot slip in between — and only when it fits all three caps. It changes once: to `settled` (the reported cost,
-- never above the reservation), `unreported` (no usable report: the reservation stays charged), `anomaly` (a report
-- that broke the rules: the reservation stays charged) or `released` (the broker refused before sending anything:
-- nothing is charged). A row still `reserved` when its Campaign ends — a stop, a failure, a restart of the API —
-- becomes `unreported`.
--
-- What this does NOT protect against: the request role may call the functions below with numbers of its own choice
-- (a settle with a lower charge, the switches). They guard against a mistake at a call site, not against SQL
-- injected into the API.

ALTER TABLE prove_switch ADD COLUMN model_disabled boolean NOT NULL DEFAULT false;
ALTER TABLE prove_switch ADD COLUMN model_changed_at timestamptz;
ALTER TABLE prove_switch ADD COLUMN model_reason text CHECK (char_length(model_reason) BETWEEN 1 AND 500);
-- A spend anomaly: no reservation is admitted until an operator clears it, across restarts.
ALTER TABLE prove_switch ADD COLUMN model_tripped boolean NOT NULL DEFAULT false;
ALTER TABLE prove_switch ADD COLUMN model_tripped_at timestamptz;
ALTER TABLE prove_switch ADD COLUMN model_trip_reason text CHECK (char_length(model_trip_reason) BETWEEN 1 AND 500);
-- The three caps, in micro-dollars: 0 until the owner writes them at the API's start. 0 admits nothing.
ALTER TABLE prove_switch ADD COLUMN campaign_cap_micro bigint NOT NULL DEFAULT 0 CHECK (campaign_cap_micro >= 0);
ALTER TABLE prove_switch ADD COLUMN month_cap_micro bigint NOT NULL DEFAULT 0 CHECK (month_cap_micro >= 0);
ALTER TABLE prove_switch ADD COLUMN lifetime_cap_micro bigint NOT NULL DEFAULT 0 CHECK (lifetime_cap_micro >= 0);

CREATE TABLE prove_spend_months (
  month text PRIMARY KEY CHECK (month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  charged_micro bigint NOT NULL DEFAULT 0 CHECK (charged_micro >= 0),
  unsettled_micro bigint NOT NULL DEFAULT 0 CHECK (unsettled_micro >= 0 AND unsettled_micro <= charged_micro),
  -- The highest level of the month's cap that was reached (judged on what is charged, reservations included), and
  -- the highest the operator was told of: a level reached and not yet announced is announced at the next start.
  alert_level smallint NOT NULL DEFAULT 0 CHECK (alert_level IN (0, 50, 80, 100)),
  announced_level smallint NOT NULL DEFAULT 0 CHECK (announced_level IN (0, 50, 80, 100))
);
REVOKE ALL ON prove_spend_months FROM PUBLIC;

CREATE TABLE prove_spend (
  org_id text NOT NULL,
  campaign_id text NOT NULL,
  turn integer NOT NULL CHECK (turn BETWEEN 1 AND 1000),
  month text NOT NULL CHECK (month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  at timestamptz NOT NULL,
  state text NOT NULL CHECK (state IN ('reserved', 'settled', 'unreported', 'anomaly', 'released')),
  model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 128),
  price_as_of date NOT NULL,
  reserved_micro bigint NOT NULL CHECK (reserved_micro > 0),
  charged_micro bigint NOT NULL CHECK (charged_micro >= 0 AND charged_micro <= reserved_micro),
  input_tokens bigint CHECK (input_tokens >= 0),
  output_tokens bigint CHECK (output_tokens >= 0),
  cache_write_tokens bigint CHECK (cache_write_tokens >= 0),
  cache_read_tokens bigint CHECK (cache_read_tokens >= 0),
  anomaly text CHECK (anomaly IN ('missing', 'malformed', 'over_bound', 'unpriced', 'served_model')),
  settled_at timestamptz,
  PRIMARY KEY (org_id, campaign_id, turn),
  FOREIGN KEY (org_id, campaign_id) REFERENCES campaigns (organization_id, id) ON DELETE CASCADE,
  CHECK ((state = 'reserved') = (settled_at IS NULL)),
  -- Only a settled call is charged less than its reservation; a released one is charged nothing.
  CHECK (state IN ('settled', 'released') OR charged_micro = reserved_micro),
  CHECK (state <> 'released' OR charged_micro = 0),
  CHECK ((state = 'anomaly') = (anomaly IS NOT NULL))
);
REVOKE ALL ON prove_spend FROM PUBLIC;

-- A call's history, whoever writes: a row changes once, from `reserved`; what was reserved, when and for which model
-- never changes. A row that is deleted while reserved (its Campaign was deleted) stops counting as in flight; what
-- the month is charged stays.
CREATE FUNCTION prove_spend_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.state = 'reserved' THEN
      UPDATE public.prove_spend_months m SET unsettled_micro = m.unsettled_micro - OLD.reserved_micro
      WHERE m.month = OLD.month;
    END IF;
    RETURN OLD;
  END IF;
  IF OLD.state <> 'reserved' OR NEW.state = 'reserved' THEN
    RAISE EXCEPTION 'a spend row is settled once' USING ERRCODE = '23514';
  END IF;
  IF (NEW.org_id, NEW.campaign_id, NEW.turn, NEW.month, NEW.at, NEW.model, NEW.price_as_of, NEW.reserved_micro)
     IS DISTINCT FROM
     (OLD.org_id, OLD.campaign_id, OLD.turn, OLD.month, OLD.at, OLD.model, OLD.price_as_of, OLD.reserved_micro)
  THEN
    RAISE EXCEPTION 'what was reserved for a call does not change' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER prove_spend_history BEFORE UPDATE OR DELETE ON prove_spend
  FOR EACH ROW EXECUTE FUNCTION prove_spend_history();

-- Reserves one model call of a running model Campaign of the transaction's Organization, or says why not. Everything
-- is read and written under the lock of the switch row and of the Campaign's row: reservations are admitted one at
-- a time, for the whole deployment, and a Campaign cannot end between the check and the row. The caps are the
-- switch row's — no caller names one. `alert`: the level of the month's cap this call reached for the first time.
CREATE FUNCTION prove_spend_reserve(
  p_campaign text, p_turn integer, p_reserve bigint, p_model text, p_price_as_of date, p_at timestamptz)
RETURNS TABLE (outcome text, month_micro bigint, month_cap_micro bigint, alert smallint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_org text := NULLIF(current_setting('app.tenant_id', true), '');
  v_month text := to_char(p_at AT TIME ZONE 'UTC', 'YYYY-MM');
  v_switch record;
  v_control record;
  v_running boolean;
  v_campaign bigint;
  v_charged bigint;
  v_lifetime bigint;
  v_was smallint;
  v_level smallint;
BEGIN
  -- A reservation of nothing is never admitted: every call costs something.
  IF p_reserve IS NULL OR p_reserve <= 0 THEN
    RAISE EXCEPTION 'a reservation is above zero' USING ERRCODE = '23514';
  END IF;
  SELECT s.killed, s.model_disabled, s.model_tripped, s.campaign_cap_micro, s.month_cap_micro, s.lifetime_cap_micro
  INTO v_switch FROM public.prove_switch s FOR UPDATE;
  SELECT (c.status = 'running' AND c.engine ->> 'name' <> 'stand-in') INTO v_running FROM public.campaigns c
  WHERE c.organization_id = v_org AND c.id = p_campaign FOR UPDATE;
  IF v_org IS NULL OR v_running IS NOT TRUE THEN
    RETURN QUERY SELECT 'campaign_ended'::text, 0::bigint, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  IF v_switch.killed THEN
    RETURN QUERY SELECT 'operator_kill'::text, 0::bigint, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  IF v_switch.model_tripped THEN
    RETURN QUERY SELECT 'model_tripped'::text, 0::bigint, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  IF v_switch.model_disabled THEN
    RETURN QUERY SELECT 'model_disabled'::text, 0::bigint, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  SELECT cc.suspended, cc.stop_requested, cc.deletion_pending INTO v_control FROM public.campaign_control(p_campaign) cc;
  IF v_control.suspended OR v_control.stop_requested OR v_control.deletion_pending THEN
    RETURN QUERY SELECT (CASE WHEN v_control.suspended THEN 'organization_suspended'
                              WHEN v_control.deletion_pending THEN 'deletion_pending'
                              ELSE 'owner_stop' END)::text, 0::bigint, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;

  INSERT INTO public.prove_spend_months (month) VALUES (v_month) ON CONFLICT DO NOTHING;
  SELECT m.charged_micro, m.alert_level INTO v_charged, v_was FROM public.prove_spend_months m
  WHERE m.month = v_month FOR UPDATE;
  SELECT COALESCE(sum(s.charged_micro), 0) INTO v_campaign FROM public.prove_spend s
  WHERE s.org_id = v_org AND s.campaign_id = p_campaign;
  SELECT COALESCE(sum(m.charged_micro), 0) INTO v_lifetime FROM public.prove_spend_months m;

  IF v_campaign + p_reserve > v_switch.campaign_cap_micro THEN
    RETURN QUERY SELECT 'spend_cap_campaign'::text, v_charged, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  IF v_lifetime + p_reserve > v_switch.lifetime_cap_micro THEN
    RETURN QUERY SELECT 'spend_cap_lifetime'::text, v_charged, v_switch.month_cap_micro, NULL::smallint;
    RETURN;
  END IF;
  IF v_charged + p_reserve > v_switch.month_cap_micro THEN
    -- The month's budget is used up for this call: the operator hears of it once.
    IF v_was < 100 THEN
      UPDATE public.prove_spend_months m SET alert_level = 100 WHERE m.month = v_month;
      RETURN QUERY SELECT 'spend_cap_month'::text, v_charged, v_switch.month_cap_micro, 100::smallint;
    ELSE
      RETURN QUERY SELECT 'spend_cap_month'::text, v_charged, v_switch.month_cap_micro, NULL::smallint;
    END IF;
    RETURN;
  END IF;

  INSERT INTO public.prove_spend (org_id, campaign_id, turn, month, at, state, model, price_as_of, reserved_micro,
    charged_micro)
  VALUES (v_org, p_campaign, p_turn, v_month, p_at, 'reserved', p_model, p_price_as_of, p_reserve, p_reserve);
  v_charged := v_charged + p_reserve;
  v_level := CASE WHEN v_charged * 100 >= v_switch.month_cap_micro * 100 THEN 100
                  WHEN v_charged * 100 >= v_switch.month_cap_micro * 80 THEN 80
                  WHEN v_charged * 100 >= v_switch.month_cap_micro * 50 THEN 50
                  ELSE 0 END;
  UPDATE public.prove_spend_months m
  SET charged_micro = v_charged, unsettled_micro = m.unsettled_micro + p_reserve,
      alert_level = GREATEST(m.alert_level, v_level)
  WHERE m.month = v_month;
  RETURN QUERY SELECT 'reserved'::text, v_charged, v_switch.month_cap_micro,
    (CASE WHEN v_level > v_was THEN v_level END)::smallint;
END
$$;
REVOKE ALL ON FUNCTION prove_spend_reserve(text, integer, bigint, text, date, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_spend_reserve(text, integer, bigint, text, date, timestamptz) TO ar_app;

-- Settles a reserved call of the transaction's Organization, once: false when there is no such reserved row (it was
-- settled, or its Campaign ended and it stays charged in full). The month it was reserved in is corrected.
CREATE FUNCTION prove_spend_settle(
  p_campaign text, p_turn integer, p_state text, p_charged bigint,
  p_input bigint, p_output bigint, p_cache_write bigint, p_cache_read bigint, p_anomaly text, p_at timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_org text := NULLIF(current_setting('app.tenant_id', true), '');
  v_row record;
BEGIN
  PERFORM 1 FROM public.prove_switch s FOR UPDATE;
  SELECT s.month, s.reserved_micro INTO v_row FROM public.prove_spend s
  WHERE s.org_id = v_org AND s.campaign_id = p_campaign AND s.turn = p_turn AND s.state = 'reserved'
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF p_state NOT IN ('settled', 'unreported', 'anomaly', 'released') OR p_charged IS NULL OR p_charged < 0
     OR p_charged > v_row.reserved_micro THEN
    RAISE EXCEPTION 'a call is charged at most what was reserved for it' USING ERRCODE = '23514';
  END IF;
  UPDATE public.prove_spend s
  SET state = p_state, charged_micro = p_charged, input_tokens = p_input, output_tokens = p_output,
      cache_write_tokens = p_cache_write, cache_read_tokens = p_cache_read, anomaly = p_anomaly, settled_at = p_at
  WHERE s.org_id = v_org AND s.campaign_id = p_campaign AND s.turn = p_turn;
  UPDATE public.prove_spend_months m
  SET charged_micro = m.charged_micro - (v_row.reserved_micro - p_charged),
      unsettled_micro = m.unsettled_micro - v_row.reserved_micro
  WHERE m.month = v_row.month;
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION prove_spend_settle(text, integer, text, bigint, bigint, bigint, bigint, bigint, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_spend_settle(text, integer, text, bigint, bigint, bigint, bigint, bigint, text, timestamptz) TO ar_app;

-- A Campaign that ends — however: a stop, a failure, a restart of the API — leaves no call open: what is still
-- reserved stays charged in full, as `unreported`.
CREATE FUNCTION prove_spend_close() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_row record;
BEGIN
  IF OLD.status IN ('queued', 'running') AND NEW.status NOT IN ('queued', 'running') THEN
    FOR v_row IN
      UPDATE public.prove_spend s SET state = 'unreported', settled_at = COALESCE(NEW.finished_at, now())
      WHERE s.org_id = NEW.organization_id AND s.campaign_id = NEW.id AND s.state = 'reserved'
      RETURNING s.month, s.reserved_micro
    LOOP
      UPDATE public.prove_spend_months m SET unsettled_micro = m.unsettled_micro - v_row.reserved_micro
      WHERE m.month = v_row.month;
    END LOOP;
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER prove_spend_close AFTER UPDATE OF status ON campaigns
  FOR EACH ROW EXECUTE FUNCTION prove_spend_close();

-- What one Campaign of the transaction's Organization is charged so far, in micro-dollars: all a tenant's
-- transaction can learn of the ledger (the API shows it in whole cents).
CREATE FUNCTION prove_spend_campaign(p_campaign text)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT COALESCE(sum(s.charged_micro), 0)::bigint FROM public.prove_spend s
  WHERE s.org_id = NULLIF(current_setting('app.tenant_id', true), '') AND s.campaign_id = p_campaign
$$;
REVOKE ALL ON FUNCTION prove_spend_campaign(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_spend_campaign(text) TO ar_app;

-- The operator's view: a month (its total, what is reserved for calls in flight, its alert levels), the lifetime
-- total, the caps, the model switch, the trip, and the month by Organization (of the rows that still exist).
CREATE FUNCTION prove_spend_state(p_month text)
RETURNS TABLE (month_micro bigint, unsettled_micro bigint, alert_level smallint, announced_level smallint,
               lifetime_micro bigint, campaign_cap_micro bigint, month_cap_micro bigint, lifetime_cap_micro bigint,
               model_disabled boolean, model_disabled_at timestamptz, model_tripped boolean, organizations jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT COALESCE(m.charged_micro, 0), COALESCE(m.unsettled_micro, 0), COALESCE(m.alert_level, 0::smallint),
    COALESCE(m.announced_level, 0::smallint),
    (SELECT COALESCE(sum(a.charged_micro), 0)::bigint FROM public.prove_spend_months a),
    s.campaign_cap_micro, s.month_cap_micro, s.lifetime_cap_micro,
    s.model_disabled, CASE WHEN s.model_disabled THEN s.model_changed_at END, s.model_tripped,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('organization_id', o.org_id, 'micro_usd', o.micro)
                               ORDER BY o.micro DESC, o.org_id)
              FROM (SELECT p.org_id, sum(p.charged_micro)::bigint AS micro FROM public.prove_spend p
                    WHERE p.month = p_month GROUP BY p.org_id
                    ORDER BY 2 DESC, 1 LIMIT 100) o), '[]'::jsonb)
  FROM public.prove_switch s LEFT JOIN public.prove_spend_months m ON m.month = p_month
$$;
REVOKE ALL ON FUNCTION prove_spend_state(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_spend_state(text) TO ar_app;
COMMENT ON FUNCTION prove_spend_state(text) IS
  'Operator routes and the ledger only: model spending across Organizations.';

CREATE FUNCTION prove_model_switch_set(p_disabled boolean, p_at timestamptz, p_reason text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_was boolean;
BEGIN
  SELECT s.model_disabled INTO v_was FROM public.prove_switch s FOR UPDATE;
  UPDATE public.prove_switch SET model_disabled = p_disabled, model_changed_at = p_at, model_reason = p_reason;
  RETURN v_was IS DISTINCT FROM p_disabled;
END
$$;
REVOKE ALL ON FUNCTION prove_model_switch_set(boolean, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_model_switch_set(boolean, timestamptz, text) TO ar_app;

-- The anomaly trip: set by the ledger at an anomaly, cleared by the operator — deliberately, with a reason.
CREATE FUNCTION prove_model_trip_set(p_tripped boolean, p_at timestamptz, p_reason text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_was boolean;
BEGIN
  SELECT s.model_tripped INTO v_was FROM public.prove_switch s FOR UPDATE;
  UPDATE public.prove_switch SET model_tripped = p_tripped, model_tripped_at = p_at, model_trip_reason = p_reason;
  RETURN v_was IS DISTINCT FROM p_tripped;
END
$$;
REVOKE ALL ON FUNCTION prove_model_trip_set(boolean, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_model_trip_set(boolean, timestamptz, text) TO ar_app;

-- The operator was told of a level of a month: never lowered.
CREATE FUNCTION prove_spend_alert_announced(p_month text, p_level smallint)
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  UPDATE public.prove_spend_months m SET announced_level = GREATEST(m.announced_level, p_level)
  WHERE m.month = p_month AND p_level IN (50, 80, 100)
$$;
REVOKE ALL ON FUNCTION prove_spend_alert_announced(text, smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_spend_alert_announced(text, smallint) TO ar_app;
