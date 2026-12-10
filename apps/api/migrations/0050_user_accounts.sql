-- Slice 24a: user accounts. A person signs in with a one-time code mailed to their address and holds a session; a
-- member of an Organization acts in it through that session (the role `owner` only, until invitations in slice 24c).
--
-- `users`, `email_codes` and `sessions` are not tenant tables: a person outlives any one Organization. The request role
-- has no grant on them and reaches them through the definer functions below only, each answering one narrow question
-- (the pattern of `auth_lookup_key`). `memberships` is a tenant table under row-level security like every other:
-- exported and purged with its Organization.
--
-- The API's clock is the one that counts: every function takes the time (`p_now`), as the rest of the schema does.

-- A person, by the address they sign in with: lower case, as `SignInEmailSchema` normalises it. No password, ever.
CREATE TABLE users (
  id text PRIMARY KEY CHECK (id ~ '^usr_[0-9a-f]{24}$'),
  email text NOT NULL UNIQUE CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254
    AND email ~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:]]+\.[^@[:space:][:cntrl:]]+$'),
  created_at timestamptz NOT NULL
);
REVOKE ALL ON users FROM PUBLIC;

-- One-time sign-in codes, by address, whether or not a user has that address yet (the first right code makes the user).
-- Only the code's hash is stored: SHA-256 over the address and the code (`address/code`), so a code matches its own
-- address only. A code is good for its TTL, for a few wrong guesses, and once; a new code for the address spends the
-- one before. Rows older than a day are removed when the next code is issued: the caps count the last day at most.
CREATE TABLE email_codes (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254),
  code_hash text NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  used_at timestamptz,
  CHECK (expires_at > created_at)
);
CREATE INDEX email_codes_by_email ON email_codes (email, created_at);
CREATE INDEX email_codes_by_time ON email_codes (created_at);
REVOKE ALL ON email_codes FROM PUBLIC;

-- Signed-in sessions. The token itself is never stored: only its SHA-256 (as a key's). A session ends when unused for
-- the idle time, at its absolute expiry, or when revoked (sign-out); ended rows are removed a day later.
CREATE TABLE sessions (
  id text PRIMARY KEY CHECK (id ~ '^ses_[0-9a-f]{24}$'),
  user_id text NOT NULL REFERENCES users(id),
  token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (expires_at > created_at AND last_used_at >= created_at)
);
CREATE INDEX sessions_by_user ON sessions (user_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);
REVOKE ALL ON sessions FROM PUBLIC;

-- Who is a member of which Organization, with which role. A tenant table: the request role reads and adds rows of its
-- transaction's Organization only. No update or delete grant: roles and removal come with slice 24c.
CREATE TABLE memberships (
  organization_id text NOT NULL REFERENCES organizations(id),
  user_id text NOT NULL REFERENCES users(id),
  role text NOT NULL CHECK (role IN ('owner')),
  created_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id, user_id)
);
CREATE INDEX memberships_by_user ON memberships (user_id);
GRANT SELECT, INSERT ON memberships TO ar_app;
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_tenant ON memberships
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Issues a code for an address: 'issued', or which cap refused it ('address-limit': `p_per_address` codes to this
-- address in the last hour; 'daily-limit': `p_per_day` codes in the last day across every address). Issuing spends the
-- address's earlier unused codes and removes rows older than a day.
CREATE FUNCTION auth_code_issue(p_email text, p_code_hash text, p_now timestamptz, p_ttl_seconds integer,
  p_per_address integer, p_per_day integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  DELETE FROM public.email_codes WHERE created_at < p_now - interval '1 day';
  IF (SELECT count(*) FROM public.email_codes
      WHERE email = p_email AND created_at > p_now - interval '1 hour') >= p_per_address THEN
    RETURN 'address-limit';
  END IF;
  IF (SELECT count(*) FROM public.email_codes WHERE created_at > p_now - interval '1 day') >= p_per_day THEN
    RETURN 'daily-limit';
  END IF;
  UPDATE public.email_codes SET used_at = p_now WHERE email = p_email AND used_at IS NULL;
  INSERT INTO public.email_codes (email, code_hash, created_at, expires_at)
  VALUES (p_email, p_code_hash, p_now, p_now + make_interval(secs => p_ttl_seconds));
  RETURN 'issued';
END
$$;
REVOKE ALL ON FUNCTION auth_code_issue(text, text, timestamptz, integer, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_code_issue(text, text, timestamptz, integer, integer, integer) TO ar_app;

-- Checks a code for an address against the address's live code (unused, unexpired). Right: the code is spent and the
-- user is answered, made now with `p_new_user_id` if the address has none (`created`). Wrong: the guess is counted and
-- the code is spent at `p_max_attempts` guesses; nothing is answered. No live code: nothing is answered. The caller
-- commits either way, so that a wrong guess counts.
CREATE FUNCTION auth_code_consume(p_email text, p_code_hash text, p_now timestamptz, p_max_attempts integer,
  p_new_user_id text)
RETURNS TABLE (user_id text, email text, created boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_code public.email_codes%ROWTYPE;
  v_user text;
BEGIN
  SELECT * INTO v_code FROM public.email_codes c
  WHERE c.email = p_email AND c.used_at IS NULL AND c.expires_at > p_now
  ORDER BY c.created_at DESC, c.id DESC LIMIT 1
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF v_code.code_hash IS DISTINCT FROM p_code_hash THEN
    UPDATE public.email_codes SET attempts = attempts + 1,
      used_at = CASE WHEN attempts + 1 >= p_max_attempts THEN p_now ELSE NULL END
    WHERE id = v_code.id;
    RETURN;
  END IF;
  UPDATE public.email_codes SET used_at = p_now WHERE id = v_code.id;
  SELECT u.id INTO v_user FROM public.users u WHERE u.email = p_email;
  IF FOUND THEN
    RETURN QUERY SELECT v_user, p_email, false;
    RETURN;
  END IF;
  INSERT INTO public.users (id, email, created_at) VALUES (p_new_user_id, p_email, p_now);
  RETURN QUERY SELECT p_new_user_id, p_email, true;
END
$$;
REVOKE ALL ON FUNCTION auth_code_consume(text, text, timestamptz, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_code_consume(text, text, timestamptz, integer, text) TO ar_app;

-- Starts a session for a user; answers when it ends at the latest. Removes sessions that ended more than a day ago.
CREATE FUNCTION auth_session_create(p_id text, p_user_id text, p_token_hash text, p_now timestamptz,
  p_absolute_seconds integer)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_expires timestamptz := p_now + make_interval(secs => p_absolute_seconds);
BEGIN
  DELETE FROM public.sessions
  WHERE expires_at < p_now - interval '1 day' OR revoked_at < p_now - interval '1 day';
  INSERT INTO public.sessions (id, user_id, token_hash, created_at, last_used_at, expires_at)
  VALUES (p_id, p_user_id, p_token_hash, p_now, p_now, v_expires);
  RETURN v_expires;
END
$$;
REVOKE ALL ON FUNCTION auth_session_create(text, text, text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_create(text, text, text, timestamptz, integer) TO ar_app;

-- The live session with this token hash, its user and the user's address; nothing when there is none (unknown,
-- revoked, past its absolute expiry, or unused for `p_idle_seconds`). A use marks the session used, at most once a
-- minute, so that a busy session does not write on every request.
CREATE FUNCTION auth_session_lookup(p_token_hash text, p_now timestamptz, p_idle_seconds integer, p_touch boolean)
RETURNS TABLE (session_id text, user_id text, email text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_session public.sessions%ROWTYPE;
BEGIN
  SELECT * INTO v_session FROM public.sessions s
  WHERE s.token_hash = p_token_hash AND s.revoked_at IS NULL AND s.expires_at > p_now
    AND s.last_used_at > p_now - make_interval(secs => p_idle_seconds);
  IF NOT FOUND THEN
    RETURN;
  END IF;
  -- Only a request is use: a live stream's re-check passes p_touch false, so it cannot keep an idle session alive.
  IF p_touch AND v_session.last_used_at < p_now - interval '1 minute' THEN
    UPDATE public.sessions SET last_used_at = p_now WHERE id = v_session.id;
  END IF;
  RETURN QUERY SELECT v_session.id, v_session.user_id, u.email FROM public.users u WHERE u.id = v_session.user_id;
END
$$;
REVOKE ALL ON FUNCTION auth_session_lookup(text, timestamptz, integer, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_lookup(text, timestamptz, integer, boolean) TO ar_app;

-- Ends the session with this token hash; true when a live session was ended.
CREATE FUNCTION auth_session_revoke(p_token_hash text, p_now timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  UPDATE public.sessions SET revoked_at = p_now
  WHERE token_hash = p_token_hash AND revoked_at IS NULL AND expires_at > p_now;
  RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION auth_session_revoke(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_revoke(text, timestamptz) TO ar_app;

-- A user's own record (`GET /v1/me`).
CREATE FUNCTION auth_user(p_user_id text)
RETURNS TABLE (id text, email text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT u.id, u.email, u.created_at FROM public.users u WHERE u.id = p_user_id
$$;
REVOKE ALL ON FUNCTION auth_user(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_user(text) TO ar_app;

-- Every Organization a user is a member of, with its name and the user's role: the one question that crosses tenants
-- (the Console's Organization picker). The caller has already found the user from a live session.
CREATE FUNCTION auth_user_memberships(p_user_id text)
RETURNS TABLE (organization_id text, name text, role text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT m.organization_id, o.name, m.role, m.created_at
  FROM public.memberships m JOIN public.organizations o ON o.id = m.organization_id
  WHERE m.user_id = p_user_id
  ORDER BY m.created_at, m.organization_id
$$;
REVOKE ALL ON FUNCTION auth_user_memberships(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_user_memberships(text) TO ar_app;

-- The members of the transaction's Organization with their addresses; nothing without a tenant. Addresses of users are
-- answered only for the members of the Organization asking.
CREATE FUNCTION auth_organization_members()
RETURNS TABLE (user_id text, email text, role text, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT m.user_id, u.email, m.role, m.created_at
  FROM public.memberships m JOIN public.users u ON u.id = m.user_id
  WHERE m.organization_id = NULLIF(current_setting('app.tenant_id', true), '')
  ORDER BY m.created_at, m.user_id
$$;
REVOKE ALL ON FUNCTION auth_organization_members() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_organization_members() TO ar_app;

-- Who made a change: every column that named an admin key now names an admin key or a member (`usr_…`). The column
-- names predate user accounts and are kept (renaming them would break the triggers that name them); where a kind
-- column says which actor it is, `admin_key` goes with a key id and `user` with a user id.
ALTER TABLE allowlist_entries DROP CONSTRAINT allowlist_entries_created_by_check,
  ADD CONSTRAINT allowlist_entries_created_by_check CHECK (created_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE containments DROP CONSTRAINT containments_created_by_check,
  ADD CONSTRAINT containments_created_by_check CHECK (created_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE containments DROP CONSTRAINT containments_lifted_by_check,
  ADD CONSTRAINT containments_lifted_by_check CHECK (lifted_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE patch_modes DROP CONSTRAINT patch_modes_updated_by_check,
  ADD CONSTRAINT patch_modes_updated_by_check CHECK (updated_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE rules_of_engagement DROP CONSTRAINT rules_of_engagement_signed_by_check,
  ADD CONSTRAINT rules_of_engagement_signed_by_check CHECK (signed_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE organization_deletions DROP CONSTRAINT organization_deletions_requested_by_check,
  ADD CONSTRAINT organization_deletions_requested_by_check CHECK (requested_by ~ '^(key|usr)_[0-9a-f]{24}$');

-- A deletion is requested by one of the Organization's admin keys, or by one of its members (its Owner).
CREATE OR REPLACE FUNCTION organization_deletion_request(p_id text, p_requested_by text, p_reason text,
  p_at timestamptz, p_purge_after timestamptz)
RETURNS TABLE (id text, organization_id text, requested_at timestamptz, purge_after timestamptz,
  cancelled_at timestamptz, purged_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
#variable_conflict use_column
DECLARE
  tenant text := NULLIF(current_setting('app.tenant_id', true), '');
BEGIN
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'organization deletion: no tenant' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.api_keys k
    WHERE k.id = p_requested_by AND k.organization_id = tenant AND k.kind = 'admin' AND k.revoked_at IS NULL
  ) AND NOT EXISTS (
    SELECT 1 FROM public.memberships m WHERE m.user_id = p_requested_by AND m.organization_id = tenant
  ) THEN
    RAISE EXCEPTION 'organization deletion: not an admin key or a member of the Organization' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
  INSERT INTO public.organization_deletions AS d (id, organization_id, organization_name, requested_at, requested_by,
    reason, purge_after)
  SELECT p_id, o.id, o.name, p_at, p_requested_by, p_reason, p_purge_after
  FROM public.organizations o WHERE o.id = tenant
  RETURNING d.id, d.organization_id, d.requested_at, d.purge_after, d.cancelled_at, d.purged_at;
END
$$;
ALTER TABLE campaigns DROP CONSTRAINT campaigns_created_by_check,
  ADD CONSTRAINT campaigns_created_by_check CHECK (created_by ~ '^(key|usr)_[0-9a-f]{24}$');
ALTER TABLE campaigns DROP CONSTRAINT campaigns_stop_requested_by_check,
  ADD CONSTRAINT campaigns_stop_requested_by_check CHECK (stop_requested_by ~ '^(key|usr)_[0-9a-f]{24}$');

ALTER TABLE audit_entries DROP CONSTRAINT audit_entries_actor_kind_check,
  ADD CONSTRAINT audit_entries_actor_kind_check CHECK (actor_kind IN ('admin_key', 'user', 'system', 'operator'));
ALTER TABLE audit_entries DROP CONSTRAINT audit_entries_actor_key_id_check,
  ADD CONSTRAINT audit_entries_actor_key_id_check CHECK (CASE actor_kind
    WHEN 'admin_key' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^key_[0-9a-f]{24}$'
    WHEN 'user' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^usr_[0-9a-f]{24}$'
    ELSE actor_key_id IS NULL END);

-- App safe mode and the Guard switch: a member throws and holds a switch as an admin key does (`user`); the operator
-- takes over a switch the Organization holds, by either.
ALTER TABLE safe_modes
  DROP CONSTRAINT safe_modes_actor_kind_check,
  ADD CONSTRAINT safe_modes_actor_kind_check CHECK (actor_kind IN ('admin_key', 'user', 'operator')),
  DROP CONSTRAINT safe_modes_actor_key_id_check,
  ADD CONSTRAINT safe_modes_actor_key_id_check CHECK (actor_key_id ~ '^(key|usr)_[0-9a-f]{24}$'),
  DROP CONSTRAINT safe_modes_check,
  ADD CONSTRAINT safe_modes_actor_names_check CHECK (CASE actor_kind
    WHEN 'admin_key' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^key_[0-9a-f]{24}$'
    WHEN 'user' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^usr_[0-9a-f]{24}$'
    ELSE actor_key_id IS NULL END),
  DROP CONSTRAINT safe_modes_check1,
  ADD CONSTRAINT safe_modes_holder_check CHECK (actor_kind IN ('admin_key', 'user') OR held_by = 'operator'),
  DROP CONSTRAINT safe_modes_held_by_check,
  ADD CONSTRAINT safe_modes_held_by_check CHECK (held_by IN ('admin_key', 'user', 'operator')),
  DROP CONSTRAINT safe_modes_lifted_actor_kind_check,
  ADD CONSTRAINT safe_modes_lifted_actor_kind_check CHECK (lifted_actor_kind IN ('admin_key', 'user', 'operator')),
  DROP CONSTRAINT safe_modes_lifted_actor_key_id_check,
  ADD CONSTRAINT safe_modes_lifted_actor_key_id_check CHECK (lifted_actor_key_id ~ '^(key|usr)_[0-9a-f]{24}$'),
  DROP CONSTRAINT safe_modes_check3,
  DROP CONSTRAINT safe_modes_check4,
  ADD CONSTRAINT safe_modes_lifter_names_check CHECK (CASE
    WHEN lifted_actor_kind = 'admin_key' THEN lifted_actor_key_id IS NOT NULL AND lifted_actor_key_id ~ '^key_[0-9a-f]{24}$'
    WHEN lifted_actor_kind = 'user' THEN lifted_actor_key_id IS NOT NULL AND lifted_actor_key_id ~ '^usr_[0-9a-f]{24}$'
    ELSE lifted_actor_key_id IS NULL END);

CREATE OR REPLACE FUNCTION safe_modes_lift_only() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.lifted_at IS NOT NULL THEN
    RAISE EXCEPTION 'A lifted safe mode cannot change.' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.held_by IS DISTINCT FROM OLD.held_by
     AND NOT (OLD.held_by IN ('admin_key', 'user') AND NEW.held_by = 'operator') THEN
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

ALTER TABLE guard_switches
  DROP CONSTRAINT guard_switches_actor_kind_check,
  ADD CONSTRAINT guard_switches_actor_kind_check CHECK (actor_kind IN ('admin_key', 'user', 'operator')),
  DROP CONSTRAINT guard_switches_actor_key_id_check,
  ADD CONSTRAINT guard_switches_actor_key_id_check CHECK (actor_key_id ~ '^(key|usr)_[0-9a-f]{24}$'),
  DROP CONSTRAINT guard_switches_check,
  ADD CONSTRAINT guard_switches_actor_names_check CHECK (CASE actor_kind
    WHEN 'admin_key' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^key_[0-9a-f]{24}$'
    WHEN 'user' THEN actor_key_id IS NOT NULL AND actor_key_id ~ '^usr_[0-9a-f]{24}$'
    ELSE actor_key_id IS NULL END),
  DROP CONSTRAINT guard_switches_held_by_check,
  ADD CONSTRAINT guard_switches_held_by_check CHECK (held_by IN ('admin_key', 'user', 'operator'));
