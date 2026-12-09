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
