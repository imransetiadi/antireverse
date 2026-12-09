-- Slice 18i: the kill switches. Runs once, as the owner of the database, inside one transaction. Extended by the later
-- steps of the slice before it is committed.
--
-- Step A (D-205): the operator chain. The operator's switches (the Campaign kill switch and its lift, suspensions,
-- the model switch and the anomaly clearing; later safe mode and the Guard switch) each write one entry, both ways, in
-- the switch's own transaction, into one append-only, hash-chained log for the whole service:
-- - `ops_audit_entries`: the entries; hashing as the Organizations' chain (0031): `seq` from 1 without gaps,
--   `prev_hash` the previous entry's `hash` (64 zeros for the first), `hash` computed by the API (`opsAuditHash`).
--   `org_id`, not `organization_id`: this is the operator's record, not the Organization's data (neither exported
--   nor purged); it outlives a deleted Organization, so it has no foreign key.
-- - `ops_audit_head`: one row, the last `seq` and `hash`, moved by the trigger only.
-- Owner-only: the request role has no grant on either table and reaches them through the definer functions below.
-- A trigger refuses UPDATE, DELETE and TRUNCATE of an entry for every role, the owner included; another refuses an
-- entry that does not follow the head, and moves the head. The head refuses DELETE and TRUNCATE for every role, and
-- UPDATE except from inside that trigger (step A review: an owner who deleted the head made every later switch fail).
--
-- `prove_switch_set` (0039) now answers whether the kill switch changed, under a row lock, so that a repeated kill or
-- lift says so in its entry (step A review).
--
-- Step B (D-197 to D-200, D-207): App safe mode; step C (D-199 to D-201, D-205): global safe mode and the fan-out of
-- its entries to the Organizations' chains; step D (D-202 to D-205): the Guard kill switch. At the end of this file.

CREATE TABLE ops_audit_head (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  seq bigint NOT NULL CHECK (seq >= 0),
  hash text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$')
);
INSERT INTO ops_audit_head (seq, hash) VALUES (0, repeat('0', 64));
REVOKE ALL ON ops_audit_head FROM PUBLIC;

CREATE TABLE ops_audit_entries (
  id text PRIMARY KEY CHECK (id ~ '^opa_[0-9a-f]{24}$'),
  seq bigint NOT NULL UNIQUE CHECK (seq >= 1),
  at timestamptz NOT NULL,
  -- The protocol's closed list (OPS_AUDIT_ACTIONS); the API validates it, the column only bounds it.
  action text NOT NULL CHECK (action ~ '^[a-z_]+(\.[a-z_]+)+$' AND char_length(action) <= 64),
  org_id text CHECK (org_id ~ '^org_[0-9a-f]{24}$'),
  app_id text CHECK (app_id ~ '^app_[0-9a-f]{24}$'),
  target_kind text NOT NULL CHECK (target_kind ~ '^[a-z_]{1,32}$'),
  target_id text NOT NULL CHECK (char_length(target_id) BETWEEN 1 AND 128),
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 500),
  request_id uuid NOT NULL,
  prev_hash text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  hash text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$')
);
REVOKE ALL ON ops_audit_entries FROM PUBLIC;

CREATE FUNCTION ops_audit_final() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'the operator chain is append-only' USING ERRCODE = '23514';
END
$$;
CREATE TRIGGER ops_audit_entries_final BEFORE UPDATE OR DELETE ON ops_audit_entries
  FOR EACH ROW EXECUTE FUNCTION ops_audit_final();
CREATE TRIGGER ops_audit_entries_no_truncate BEFORE TRUNCATE ON ops_audit_entries
  FOR EACH STATEMENT EXECUTE FUNCTION ops_audit_final();

-- The head moves only with an entry: UPDATE only from inside a trigger (the advance below), never DELETE or TRUNCATE.
CREATE FUNCTION ops_audit_head_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND pg_trigger_depth() > 1 THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'the operator chain head moves only with an entry' USING ERRCODE = '23514';
END
$$;
CREATE TRIGGER ops_audit_head_guard BEFORE UPDATE OR DELETE ON ops_audit_head
  FOR EACH ROW EXECUTE FUNCTION ops_audit_head_guard();
CREATE TRIGGER ops_audit_head_no_truncate BEFORE TRUNCATE ON ops_audit_head
  FOR EACH STATEMENT EXECUTE FUNCTION ops_audit_head_guard();

CREATE FUNCTION ops_audit_advance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  head_seq bigint;
  head_hash text;
BEGIN
  SELECT h.seq, h.hash INTO head_seq, head_hash FROM public.ops_audit_head h FOR UPDATE;
  IF NEW.seq <> head_seq + 1 OR NEW.prev_hash <> head_hash THEN
    RAISE EXCEPTION 'operator chain: an entry must follow the head (seq %, expected %)', NEW.seq, head_seq + 1
      USING ERRCODE = '23514';
  END IF;
  UPDATE public.ops_audit_head SET seq = NEW.seq, hash = NEW.hash;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ops_audit_advance() FROM PUBLIC;
CREATE TRIGGER ops_audit_entries_chain BEFORE INSERT ON ops_audit_entries
  FOR EACH ROW EXECUTE FUNCTION ops_audit_advance();

-- The head, locked for the rest of the caller's transaction: the writer computes the next entry from it.
CREATE FUNCTION ops_audit_head_lock()
RETURNS TABLE (seq bigint, hash text)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  SELECT h.seq, h.hash FROM public.ops_audit_head h FOR UPDATE
$$;
REVOKE ALL ON FUNCTION ops_audit_head_lock() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_head_lock() TO ar_app;

-- The head as it stands, without a lock: what verification runs up to.
CREATE FUNCTION ops_audit_head_read()
RETURNS TABLE (seq bigint, hash text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT h.seq, h.hash FROM public.ops_audit_head h
$$;
REVOKE ALL ON FUNCTION ops_audit_head_read() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_head_read() TO ar_app;

CREATE FUNCTION ops_audit_append(
  p_id text, p_seq bigint, p_at timestamptz, p_action text, p_org_id text, p_app_id text, p_target_kind text,
  p_target_id text, p_reason text, p_summary text, p_request_id uuid, p_prev_hash text, p_hash text)
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  INSERT INTO public.ops_audit_entries (id, seq, at, action, org_id, app_id, target_kind, target_id, reason, summary,
    request_id, prev_hash, hash)
  VALUES (p_id, p_seq, p_at, p_action, p_org_id, p_app_id, p_target_kind, p_target_id, p_reason, p_summary,
    p_request_id, p_prev_hash, p_hash)
$$;
REVOKE ALL ON FUNCTION ops_audit_append(text, bigint, timestamptz, text, text, text, text, text, text, text, uuid,
  text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_append(text, bigint, timestamptz, text, text, text, text, text, text, text, uuid,
  text, text) TO ar_app;

-- Entries with p_after < seq <= p_upto, oldest first, at most p_limit (1..1000): verification's pages.
CREATE FUNCTION ops_audit_after(p_after bigint, p_limit integer, p_upto bigint)
RETURNS SETOF ops_audit_entries
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT * FROM public.ops_audit_entries e WHERE e.seq > p_after AND e.seq <= p_upto
  ORDER BY e.seq LIMIT LEAST(GREATEST(p_limit, 0), 1000)
$$;
REVOKE ALL ON FUNCTION ops_audit_after(bigint, integer, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_after(bigint, integer, bigint) TO ar_app;

-- Entries with seq < p_before (all when null), newest first, at most p_limit (1..1000): the list's pages.
CREATE FUNCTION ops_audit_before(p_before bigint, p_limit integer)
RETURNS SETOF ops_audit_entries
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT * FROM public.ops_audit_entries e WHERE p_before IS NULL OR e.seq < p_before
  ORDER BY e.seq DESC LIMIT LEAST(GREATEST(p_limit, 0), 1000)
$$;
REVOKE ALL ON FUNCTION ops_audit_before(bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_before(bigint, integer) TO ar_app;

-- How many entries lie beyond a seq: only the owner, past the trigger, could have written one beyond the head.
CREATE FUNCTION ops_audit_count_after(p_seq bigint)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT count(*) FROM public.ops_audit_entries e WHERE e.seq > p_seq
$$;
REVOKE ALL ON FUNCTION ops_audit_count_after(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_audit_count_after(bigint) TO ar_app;

-- The kill switch, as 0039 set it, now answering whether its state changed (step A review). The row is locked, so two
-- concurrent requests cannot both see a change.
DROP FUNCTION prove_switch_set(boolean, timestamptz, text);
CREATE FUNCTION prove_switch_set(p_killed boolean, p_at timestamptz, p_reason text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_was boolean;
BEGIN
  SELECT s.killed INTO v_was FROM public.prove_switch s FOR UPDATE;
  UPDATE public.prove_switch SET killed = p_killed, changed_at = p_at, reason = p_reason;
  RETURN v_was IS DISTINCT FROM p_killed;
END
$$;
REVOKE ALL ON FUNCTION prove_switch_set(boolean, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION prove_switch_set(boolean, timestamptz, text) TO ar_app;

-- Step B: App safe mode (D-197 to D-200, D-207, D-209). One row per interval of one App Environment in safe mode:
-- `since` when it was thrown, with the reason and who threw it (an admin key, or the operator); `lifted_at` when it was
-- lifted, with the lift's reason and who lifted it. At most one interval of an App Environment is open (not lifted):
-- that is its state, which the bundle route reads on every request. Closed intervals stay: they mark the Events
-- recorded inside them (D-207) and outlive nothing the Organization owns (purged with it, exported with it). The
-- request role may read and add rows and set only the lift columns and the holder; a trigger holds for every role, the
-- owner included: only the lift changes a row, from open to lifted, besides the holder of an open row passing from the
-- admin key to the operator; a lifted row is final.
-- `held_by` (D-210, the owner): who holds the open period. The thrower holds it; an operator throw over an admin-held
-- period makes the operator the holder. An admin key cannot lift a period the operator holds (the API refuses it).
CREATE TABLE safe_modes (
  organization_id text NOT NULL REFERENCES organizations(id),
  app_id text NOT NULL REFERENCES apps(id),
  environment text NOT NULL CHECK (environment IN ('production', 'staging', 'development')),
  since timestamptz NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  actor_kind text NOT NULL CHECK (actor_kind IN ('admin_key', 'operator')),
  actor_key_id text CHECK (actor_key_id ~ '^key_[0-9a-f]{24}$'),
  held_by text NOT NULL CHECK (held_by IN ('admin_key', 'operator')),
  lifted_at timestamptz,
  lifted_reason text CHECK (char_length(lifted_reason) BETWEEN 1 AND 500),
  lifted_actor_kind text CHECK (lifted_actor_kind IN ('admin_key', 'operator')),
  lifted_actor_key_id text CHECK (lifted_actor_key_id ~ '^key_[0-9a-f]{24}$'),
  PRIMARY KEY (organization_id, app_id, environment, since),
  -- An admin key names itself; the operator has no key.
  CHECK ((actor_kind = 'admin_key') = (actor_key_id IS NOT NULL)),
  -- The operator's throw is the operator's to lift.
  CHECK (actor_kind = 'admin_key' OR held_by = 'operator'),
  -- A lift is complete or absent, and never before the throw.
  CHECK ((lifted_at IS NULL) = (lifted_reason IS NULL) AND (lifted_at IS NULL) = (lifted_actor_kind IS NULL)),
  CHECK (lifted_actor_key_id IS NULL OR lifted_actor_kind = 'admin_key'),
  CHECK (lifted_actor_kind IS DISTINCT FROM 'admin_key' OR lifted_actor_key_id IS NOT NULL),
  CHECK (lifted_at IS NULL OR lifted_at >= since)
);
-- The open interval of an App Environment: at most one.
CREATE UNIQUE INDEX safe_modes_open ON safe_modes (organization_id, app_id, environment) WHERE lifted_at IS NULL;

GRANT SELECT, INSERT ON safe_modes TO ar_app;
GRANT UPDATE (held_by, lifted_at, lifted_reason, lifted_actor_kind, lifted_actor_key_id) ON safe_modes TO ar_app;

ALTER TABLE safe_modes ENABLE ROW LEVEL SECURITY;
ALTER TABLE safe_modes FORCE ROW LEVEL SECURITY;
-- The same condition as on every tenant table (see 0001_init.sql for why NULLIF is required).
CREATE POLICY safe_modes_tenant ON safe_modes
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE FUNCTION safe_modes_lift_only() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.lifted_at IS NOT NULL THEN
    RAISE EXCEPTION 'A lifted safe mode cannot change.' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.held_by IS DISTINCT FROM OLD.held_by AND NOT (OLD.held_by = 'admin_key' AND NEW.held_by = 'operator') THEN
    RAISE EXCEPTION 'Only the operator may take over a safe mode.' USING ERRCODE = 'check_violation';
  END IF;
  IF (to_jsonb(NEW) - 'held_by' - 'lifted_at' - 'lifted_reason' - 'lifted_actor_kind' - 'lifted_actor_key_id')
     IS DISTINCT FROM (to_jsonb(OLD) - 'held_by' - 'lifted_at' - 'lifted_reason' - 'lifted_actor_kind'
       - 'lifted_actor_key_id') THEN
    RAISE EXCEPTION 'Only lifting may change a safe mode.' USING ERRCODE = 'check_violation';
  END IF;
  -- A lift ends after the receipt of every stored Event received during the interval, so that lifting never unmarks
  -- an Event already stored (an Event is marked by the earlier of its ts and its receipt).
  IF NEW.lifted_at IS NOT NULL AND EXISTS (SELECT 1 FROM events e
      WHERE e.organization_id = NEW.organization_id AND e.app_id = NEW.app_id AND e.environment = NEW.environment
        AND e.received_at >= NEW.since AND e.received_at >= NEW.lifted_at) THEN
    RAISE EXCEPTION 'A safe mode is lifted after the receipt of every Event stored during it.'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER safe_modes_lift_only BEFORE UPDATE ON safe_modes
  FOR EACH ROW EXECUTE FUNCTION safe_modes_lift_only();

-- A row is only ever added open, and after everything already recorded for its App Environment: after the start and
-- the lift of every earlier interval, and after the receipt of every stored Event. An Event is marked by the earlier of
-- its `ts` and its receipt, so adding an interval never changes the mark of an Event already stored (review of step B:
-- the request role could otherwise add a back-dated, lifted interval). Not anchored to now(): the API's clock is the
-- one that counts, and a test's clock is not the database's.
CREATE FUNCTION safe_modes_add_only_after() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.lifted_at IS NOT NULL OR NEW.lifted_reason IS NOT NULL OR NEW.lifted_actor_kind IS NOT NULL
     OR NEW.lifted_actor_key_id IS NOT NULL THEN
    RAISE EXCEPTION 'A safe mode is added open.' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.held_by IS DISTINCT FROM NEW.actor_kind THEN
    RAISE EXCEPTION 'A safe mode is added held by its thrower.' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM safe_modes p
      WHERE p.organization_id = NEW.organization_id AND p.app_id = NEW.app_id AND p.environment = NEW.environment
        AND (p.since >= NEW.since OR p.lifted_at > NEW.since)) THEN
    RAISE EXCEPTION 'A safe mode starts after every earlier one.' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM events e
      WHERE e.organization_id = NEW.organization_id AND e.app_id = NEW.app_id AND e.environment = NEW.environment
        AND e.received_at >= NEW.since) THEN
    RAISE EXCEPTION 'A safe mode starts after the receipt of every stored Event.' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER safe_modes_add_only_after BEFORE INSERT ON safe_modes
  FOR EACH ROW EXECUTE FUNCTION safe_modes_add_only_after();

-- The operator's App safe mode names an App only: its Organization, or null when there is no such App. The operator
-- routes run without a tenant; this answers that one question and nothing else about the App, and only there: in a
-- tenant transaction it answers null, so no tenant learns another's Organization from an App id (review of step B).
CREATE FUNCTION ops_app_organization(p_app_id text)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT a.organization_id FROM public.apps a
  WHERE a.id = p_app_id AND NULLIF(current_setting('app.tenant_id', true), '') IS NULL
$$;
REVOKE ALL ON FUNCTION ops_app_organization(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_app_organization(text) TO ar_app;

-- Step C: global safe mode (D-199 to D-201, D-205, D-207, D-209). The operator's only. One row per period of global
-- safe mode: `since` when the operator threw it, with the reason; `lifted_at` when the operator lifted it, with the
-- lift's reason. At most one period is open (not lifted): that is the state, which the bundle route reads on every
-- request. Closed periods stay: they mark the Events recorded inside them (D-207). The operator's record, like the
-- operator chain: owner-only, no tenant identifier, neither exported nor purged; the request role reaches it through
-- the definer functions below only. The same protections as `safe_modes`, for every role, the owner included: a period
-- is added open, after the start and the lift of every earlier one and after the receipt of every stored Event; only
-- the lift changes it, once, never before the receipt of an Event stored during it; it is never deleted.
-- The probe's Organization (`system_organizations`, D-201) is exempt: the functions that answer a period for an
-- Organization answer none for it, so its bundle keeps enforcing its marked block and its Events are never marked.
CREATE TABLE platform_safe_modes (
  since timestamptz PRIMARY KEY,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  lifted_at timestamptz,
  lifted_reason text CHECK (char_length(lifted_reason) BETWEEN 1 AND 500),
  CHECK ((lifted_at IS NULL) = (lifted_reason IS NULL)),
  CHECK (lifted_at IS NULL OR lifted_at >= since)
);
-- The open period: at most one.
CREATE UNIQUE INDEX platform_safe_modes_open ON platform_safe_modes ((lifted_at IS NULL)) WHERE lifted_at IS NULL;
REVOKE ALL ON platform_safe_modes FROM PUBLIC;

-- The latest receipt of a stored Event of any Organization, at or after `p_from` (every one when null); null when
-- there is none. Per App through `events_recent` (an Event is only ever stored for an App, through its Shield key),
-- not one scan of every Event. The owner's, for the triggers and functions below; the request role cannot call it.
CREATE FUNCTION events_latest_receipt(p_from timestamptz)
RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT max(x.m) FROM public.apps a
  CROSS JOIN LATERAL (
    SELECT max(e.received_at) AS m FROM public.events e
    WHERE e.organization_id = a.organization_id AND e.app_id = a.id AND (p_from IS NULL OR e.received_at >= p_from)
  ) x
$$;
REVOKE ALL ON FUNCTION events_latest_receipt(timestamptz) FROM PUBLIC;

CREATE FUNCTION platform_safe_modes_add_only_after() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF NEW.lifted_at IS NOT NULL OR NEW.lifted_reason IS NOT NULL THEN
    RAISE EXCEPTION 'A global safe mode is added open.' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM public.platform_safe_modes p WHERE p.since >= NEW.since OR p.lifted_at > NEW.since) THEN
    RAISE EXCEPTION 'A global safe mode starts after every earlier one.' USING ERRCODE = 'check_violation';
  END IF;
  IF public.events_latest_receipt(NEW.since) IS NOT NULL THEN
    RAISE EXCEPTION 'A global safe mode starts after the receipt of every stored Event.'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION platform_safe_modes_add_only_after() FROM PUBLIC;
CREATE TRIGGER platform_safe_modes_add_only_after BEFORE INSERT ON platform_safe_modes
  FOR EACH ROW EXECUTE FUNCTION platform_safe_modes_add_only_after();

CREATE FUNCTION platform_safe_modes_lift_only() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF TG_OP <> 'UPDATE' THEN
    RAISE EXCEPTION 'A global safe mode is never deleted.' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.lifted_at IS NOT NULL THEN
    RAISE EXCEPTION 'A lifted global safe mode cannot change.' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.since IS DISTINCT FROM OLD.since OR NEW.reason IS DISTINCT FROM OLD.reason THEN
    RAISE EXCEPTION 'Only lifting may change a global safe mode.' USING ERRCODE = 'check_violation';
  END IF;
  -- A lift ends after the receipt of every Event stored during the period: lifting never unmarks a stored Event.
  IF NEW.lifted_at IS NOT NULL AND public.events_latest_receipt(NEW.since) >= NEW.lifted_at THEN
    RAISE EXCEPTION 'A global safe mode is lifted after the receipt of every Event stored during it.'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION platform_safe_modes_lift_only() FROM PUBLIC;
CREATE TRIGGER platform_safe_modes_lift_only BEFORE UPDATE OR DELETE ON platform_safe_modes
  FOR EACH ROW EXECUTE FUNCTION platform_safe_modes_lift_only();
CREATE TRIGGER platform_safe_modes_no_truncate BEFORE TRUNCATE ON platform_safe_modes
  FOR EACH STATEMENT EXECUTE FUNCTION platform_safe_modes_lift_only();

-- Throws global safe mode at `p_at` unless it is on: then nothing changes (`changed` false). `since` is `p_at`, or later
-- when the clock has not moved past what the table and the Events hold (1 ms after the latest period's start, its lift,
-- 1 ms after the latest receipt of a stored Event) — what the insert trigger requires. The table is locked: of two
-- concurrent throws one inserts and the other finds the open period. Without a tenant only (review L1): an
-- Organization's transaction is refused.
CREATE FUNCTION platform_safe_mode_enable(p_at timestamptz, p_reason text)
RETURNS TABLE (changed boolean, since timestamptz, reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_since timestamptz;
  v_reason text;
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'Global safe mode is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  LOCK TABLE public.platform_safe_modes IN SHARE ROW EXCLUSIVE MODE;
  SELECT p.since, p.reason INTO v_since, v_reason FROM public.platform_safe_modes p WHERE p.lifted_at IS NULL;
  IF FOUND THEN
    RETURN QUERY SELECT false, v_since, v_reason;
    RETURN;
  END IF;
  v_since := GREATEST(
    p_at,
    (SELECT GREATEST(max(p.since) + interval '1 millisecond', max(p.lifted_at)) FROM public.platform_safe_modes p),
    public.events_latest_receipt(NULL) + interval '1 millisecond');
  INSERT INTO public.platform_safe_modes (since, reason) VALUES (v_since, p_reason);
  RETURN QUERY SELECT true, v_since, p_reason;
END
$$;
REVOKE ALL ON FUNCTION platform_safe_mode_enable(timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_safe_mode_enable(timestamptz, text) TO ar_app;

-- Lifts global safe mode at `p_at`, or 1 ms after the last receipt of an Event during the period when the clock is not
-- past it (the update trigger). Answers the period it closed; no row when none was open. Without a tenant only.
CREATE FUNCTION platform_safe_mode_disable(p_at timestamptz, p_reason text)
RETURNS TABLE (since timestamptz, lifted_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'Global safe mode is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  LOCK TABLE public.platform_safe_modes IN SHARE ROW EXCLUSIVE MODE;
  RETURN QUERY
  UPDATE public.platform_safe_modes p
  SET lifted_at = GREATEST(p_at, p.since, public.events_latest_receipt(p.since) + interval '1 millisecond'),
    lifted_reason = p_reason
  WHERE p.lifted_at IS NULL
  RETURNING p.since, p.lifted_at;
END
$$;
REVOKE ALL ON FUNCTION platform_safe_mode_disable(timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_safe_mode_disable(timestamptz, text) TO ar_app;

-- The open period of global safe mode as it applies to an Organization: none for an exempt (system) Organization.
-- `p_org` null: the period as it stands, for the operator. Any transaction: it names no tenant data.
-- The exemption is evaluated as `system_organizations` stands now (review L5), here and in the periods below: an
-- Organization registered as a system one later is exempt from every period, past ones included (its Events read back
-- unmarked), and one unregistered is no longer exempt from any. Only the probe's Organization is registered, at setup.
CREATE FUNCTION platform_safe_mode_open(p_org text)
RETURNS TABLE (since timestamptz, reason text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT p.since, p.reason FROM public.platform_safe_modes p
  WHERE p.lifted_at IS NULL
    AND (p_org IS NULL OR NOT EXISTS (SELECT 1 FROM public.system_organizations s WHERE s.org_id = p_org))
$$;
REVOKE ALL ON FUNCTION platform_safe_mode_open(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_safe_mode_open(text) TO ar_app;

-- Every period of global safe mode as it applies to an Organization (none for an exempt one): what marks its Events.
CREATE FUNCTION platform_safe_mode_periods(p_org text)
RETURNS TABLE (since timestamptz, lifted_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT p.since, p.lifted_at FROM public.platform_safe_modes p
  WHERE NOT EXISTS (SELECT 1 FROM public.system_organizations s WHERE s.org_id = p_org)
$$;
REVOKE ALL ON FUNCTION platform_safe_mode_periods(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_safe_mode_periods(text) TO ar_app;

-- The fan-out (D-205): a global switch changes every Organization's protection, so each affected Organization's chain
-- gets one entry, each way. The switch commits first, with its operator-chain entry and one `ops_fanout` row naming
-- what to write; `ops_fanout_targets` holds the Organizations affected (every Organization at the switch, the system
-- ones excepted), each marked done in the same transaction as its entry — so a fan-out cut anywhere is completed by
-- the next run without writing an entry twice. Owner-only operator records, `org_id` not `organization_id` (as the
-- operator chain: neither exported nor purged; no foreign key, a deleted Organization is skipped).
CREATE TABLE ops_fanout (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  action text NOT NULL CHECK (action IN ('platform.safe_mode.enable', 'platform.safe_mode.disable',
    'platform.guard.update')),
  at timestamptz NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 500),
  request_id uuid NOT NULL,
  completed_at timestamptz,
  CHECK (completed_at IS NULL OR completed_at >= at)
);
REVOKE ALL ON ops_fanout FROM PUBLIC;

CREATE TABLE ops_fanout_targets (
  fanout_id bigint NOT NULL REFERENCES ops_fanout(id),
  org_id text NOT NULL CHECK (org_id ~ '^org_[0-9a-f]{24}$'),
  done_at timestamptz,
  -- Runs in which this target's entry failed to be written (review L4): it was skipped, the others went on.
  failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  PRIMARY KEY (fanout_id, org_id)
);
REVOKE ALL ON ops_fanout_targets FROM PUBLIC;

-- Adds a fan-out and its targets, in the switch's transaction; answers its id. Without a tenant only (review L1).
CREATE FUNCTION ops_fanout_add(p_action text, p_at timestamptz, p_reason text, p_summary text, p_request_id uuid)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_id bigint;
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'The fan-out is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  INSERT INTO public.ops_fanout (action, at, reason, summary, request_id)
  VALUES (p_action, p_at, p_reason, p_summary, p_request_id) RETURNING id INTO v_id;
  INSERT INTO public.ops_fanout_targets (fanout_id, org_id)
  SELECT v_id, o.id FROM public.organizations o
  WHERE NOT EXISTS (SELECT 1 FROM public.system_organizations s WHERE s.org_id = o.id);
  RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION ops_fanout_add(text, timestamptz, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_add(text, timestamptz, text, text, uuid) TO ar_app;

-- The next targets not done, of the fan-outs not complete, in the order the switches were made (an Organization gets
-- a throw's entry before the following lift's), after (`p_after_fanout`, `p_after_org`) when given — a run pages past
-- the targets it skipped (review L4) — at most `p_limit` (1..1000). Without a tenant only.
CREATE FUNCTION ops_fanout_next(p_limit integer, p_after_fanout bigint, p_after_org text)
RETURNS TABLE (fanout_id bigint, org_id text, action text, at timestamptz, reason text, summary text, request_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT f.id, t.org_id, f.action, f.at, f.reason, f.summary, f.request_id
  FROM public.ops_fanout f JOIN public.ops_fanout_targets t ON t.fanout_id = f.id
  WHERE f.completed_at IS NULL AND t.done_at IS NULL
    AND (p_after_fanout IS NULL OR (f.id, t.org_id) > (p_after_fanout, p_after_org))
    AND NULLIF(current_setting('app.tenant_id', true), '') IS NULL
  ORDER BY f.id, t.org_id
  LIMIT LEAST(GREATEST(p_limit, 0), 1000)
$$;
REVOKE ALL ON FUNCTION ops_fanout_next(integer, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_next(integer, bigint, text) TO ar_app;

-- Marks one target done, in the transaction of that Organization (the one that writes its entry): true when this call
-- marked it, false when it was done already or the Organization no longer exists (marked done, nothing to write). A
-- transaction of another Organization, or of none, is refused. Tenant-bound by design, unlike every other function of
-- the fan-out (review L1): the claim must commit with the entry it allows, in that Organization's own transaction.
CREATE FUNCTION ops_fanout_claim(p_fanout bigint, p_org text, p_at timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_claimed boolean;
BEGIN
  IF p_org IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '') THEN
    RAISE EXCEPTION 'A fan-out target is claimed in its own Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  UPDATE public.ops_fanout_targets t SET done_at = p_at
  WHERE t.fanout_id = p_fanout AND t.org_id = p_org AND t.done_at IS NULL;
  v_claimed := FOUND;
  RETURN v_claimed AND EXISTS (SELECT 1 FROM public.organizations o WHERE o.id = p_org);
END
$$;
REVOKE ALL ON FUNCTION ops_fanout_claim(bigint, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_claim(bigint, text, timestamptz) TO ar_app;

-- Completes every fan-out with no target left; answers how many. Without a tenant only (review L1).
CREATE FUNCTION ops_fanout_complete(p_at timestamptz)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_done integer;
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'The fan-out is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  WITH done AS (
    UPDATE public.ops_fanout f SET completed_at = GREATEST(p_at, f.at)
    WHERE f.completed_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM public.ops_fanout_targets t WHERE t.fanout_id = f.id AND t.done_at IS NULL)
    RETURNING 1)
  SELECT count(*)::integer INTO v_done FROM done;
  RETURN v_done;
END
$$;
REVOKE ALL ON FUNCTION ops_fanout_complete(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_complete(timestamptz) TO ar_app;

-- How many fan-outs are not complete: what `/ops` shows as pending.
CREATE FUNCTION ops_fanout_pending()
RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT count(*)::integer FROM public.ops_fanout f WHERE f.completed_at IS NULL
$$;
REVOKE ALL ON FUNCTION ops_fanout_pending() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_pending() TO ar_app;

-- The day last reminded of, per open safe mode period (review L2): the reminder job (owner) compares the whole days a
-- period has held with this, so a restart across a day's boundary still sends that day's reminder and never sends one
-- twice. `period` names the period: `global/<since ms>` or `app/<organization>/<app>/<environment>/<since ms>`. A row
-- of a period no longer open is removed by the next run. Owner-only, as the operator's records; no tenant text.
CREATE TABLE safe_mode_reminders (
  period text PRIMARY KEY CHECK (period ~ '^(global|app/org_[0-9a-f]{24}/app_[0-9a-f]{24}/(production|staging|development))/[0-9]+$'),
  days integer NOT NULL CHECK (days >= 1)
);
REVOKE ALL ON safe_mode_reminders FROM PUBLIC;

-- Records a failed attempt at one target (review L4); without a tenant only, as the fan-out's runs.
CREATE FUNCTION ops_fanout_failed(p_fanout bigint, p_org text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'The fan-out is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  UPDATE public.ops_fanout_targets t SET failures = t.failures + 1
  WHERE t.fanout_id = p_fanout AND t.org_id = p_org AND t.done_at IS NULL;
END
$$;
REVOKE ALL ON FUNCTION ops_fanout_failed(bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_failed(bigint, text) TO ar_app;

-- Targets not done, of fan-outs not complete, that failed at least once: what `/ops` shows beside the pending ones.
CREATE FUNCTION ops_fanout_failures()
RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT count(*)::integer FROM public.ops_fanout f JOIN public.ops_fanout_targets t ON t.fanout_id = f.id
  WHERE f.completed_at IS NULL AND t.done_at IS NULL AND t.failures > 0
$$;
REVOKE ALL ON FUNCTION ops_fanout_failures() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_fanout_failures() TO ar_app;

-- Step D: the Guard kill switch (D-202 to D-205, D-209). Levels `on`, `integrity_off`, `off`.
-- `guard_switches`: one row per App whose level was ever set — its level now, since when, why, who set it, and who holds
-- it (`held_by`: a level the operator set is the operator's to change, as D-210 — the API refuses the admin key's
-- change). A row at `on` stays (the last change); the history is the audit chains. A tenant table: row-level security,
-- exported and purged with the Organization. The request role reads, adds and updates rows; never deletes.
CREATE TABLE guard_switches (
  organization_id text NOT NULL REFERENCES organizations(id),
  app_id text NOT NULL REFERENCES apps(id),
  level text NOT NULL CHECK (level IN ('on', 'integrity_off', 'off')),
  since timestamptz NOT NULL,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  actor_kind text NOT NULL CHECK (actor_kind IN ('admin_key', 'operator')),
  actor_key_id text CHECK (actor_key_id ~ '^key_[0-9a-f]{24}$'),
  held_by text NOT NULL CHECK (held_by IN ('admin_key', 'operator')),
  PRIMARY KEY (organization_id, app_id),
  CHECK ((actor_kind = 'admin_key') = (actor_key_id IS NOT NULL)),
  CHECK (held_by = actor_kind)
);
GRANT SELECT, INSERT, UPDATE ON guard_switches TO ar_app;
ALTER TABLE guard_switches ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard_switches FORCE ROW LEVEL SECURITY;
CREATE POLICY guard_switches_tenant ON guard_switches
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- The global level: one row, the operator's. Owner-only, no tenant identifier; the request role reaches it through the
-- definer functions below only. `since` and `reason` of the last change (none before the first).
CREATE TABLE platform_guard_switch (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  level text NOT NULL CHECK (level IN ('on', 'integrity_off', 'off')),
  since timestamptz,
  reason text CHECK (char_length(reason) BETWEEN 1 AND 500),
  CHECK ((since IS NULL) = (reason IS NULL)),
  CHECK (level = 'on' OR since IS NOT NULL)
);
INSERT INTO platform_guard_switch (level) VALUES ('on');
REVOKE ALL ON platform_guard_switch FROM PUBLIC;

CREATE FUNCTION platform_guard_switch_keep() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'The global Guard switch is never deleted.' USING ERRCODE = 'check_violation';
END
$$;
CREATE TRIGGER platform_guard_switch_keep BEFORE DELETE ON platform_guard_switch
  FOR EACH ROW EXECUTE FUNCTION platform_guard_switch_keep();
CREATE TRIGGER platform_guard_switch_no_truncate BEFORE TRUNCATE ON platform_guard_switch
  FOR EACH STATEMENT EXECUTE FUNCTION platform_guard_switch_keep();

-- Sets the global level at `p_at`; answers the level before, whether it changed, and the row after. Without a tenant
-- only (as global safe mode). A request for the level in force changes nothing (`changed` false).
CREATE FUNCTION platform_guard_set(p_level text, p_at timestamptz, p_reason text)
RETURNS TABLE (changed boolean, previous text, level text, since timestamptz, reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_previous text;
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'The global Guard switch is the operator''s: not from an Organization''s transaction.'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  SELECT g.level INTO v_previous FROM public.platform_guard_switch g FOR UPDATE;
  IF v_previous IS DISTINCT FROM p_level THEN
    UPDATE public.platform_guard_switch g SET level = p_level, since = p_at, reason = p_reason;
  END IF;
  RETURN QUERY SELECT v_previous IS DISTINCT FROM p_level, v_previous, g.level, g.since, g.reason
    FROM public.platform_guard_switch g;
END
$$;
REVOKE ALL ON FUNCTION platform_guard_set(text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_guard_set(text, timestamptz, text) TO ar_app;

-- The global level as it applies to an Organization: `on` (no row) for an exempt (system) Organization, as global safe
-- mode (D-201). `p_org` null: the level as it stands, for the operator. Any transaction.
CREATE FUNCTION platform_guard_open(p_org text)
RETURNS TABLE (level text, since timestamptz, reason text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT g.level, g.since, g.reason FROM public.platform_guard_switch g
  WHERE g.level <> 'on'
    AND (p_org IS NULL OR NOT EXISTS (SELECT 1 FROM public.system_organizations s WHERE s.org_id = p_org))
$$;
REVOKE ALL ON FUNCTION platform_guard_open(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_guard_open(text) TO ar_app;

-- The effective Guard level of an App for the public attestation endpoints, which run without a tenant: the stricter
-- of its own level and the global one (the global one not for a system Organization's App); null when there is no such
-- App. Answers that one word and nothing else about the App.
CREATE FUNCTION attest_guard_level(p_app_id text)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT CASE
    WHEN 'off' IN (own.level, global.level) THEN 'off'
    WHEN 'integrity_off' IN (own.level, global.level) THEN 'integrity_off'
    ELSE 'on' END
  FROM public.apps a
  LEFT JOIN public.guard_switches own ON own.organization_id = a.organization_id AND own.app_id = a.id
  LEFT JOIN LATERAL (SELECT o.level FROM public.platform_guard_open(a.organization_id) o) global ON true
  WHERE a.id = p_app_id
$$;
REVOKE ALL ON FUNCTION attest_guard_level(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION attest_guard_level(text) TO ar_app;
