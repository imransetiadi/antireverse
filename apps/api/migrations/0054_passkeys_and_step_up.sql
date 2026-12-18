-- Slice 24b: passkeys (WebAuthn credentials) and step-up.
--
-- Like `users`, `email_codes` and `sessions`, these tables belong to no tenant and the request role has no grant on
-- them: each question has one SECURITY DEFINER function, bound to the user it is asked for. A passkey stores the public
-- key only (SPKI DER, base64url), never anything the authenticator keeps secret.

CREATE TABLE passkeys (
  id text PRIMARY KEY CHECK (id ~ '^pk_[0-9a-f]{24}$'),
  user_id text NOT NULL REFERENCES users(id),
  credential_id text NOT NULL UNIQUE CHECK (char_length(credential_id) BETWEEN 1 AND 1400),
  public_key text NOT NULL,
  sign_count bigint NOT NULL CHECK (sign_count >= 0),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  created_at timestamptz NOT NULL,
  last_used_at timestamptz
);
CREATE INDEX passkeys_by_user ON passkeys (user_id);
REVOKE ALL ON passkeys FROM PUBLIC;

-- The one challenge a user has open for a ceremony (`register`, `step-up`); a new one replaces it, and it is spent once.
CREATE TABLE webauthn_challenges (
  user_id text NOT NULL REFERENCES users(id),
  purpose text NOT NULL CHECK (purpose IN ('register', 'step-up')),
  challenge text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, purpose)
);
REVOKE ALL ON webauthn_challenges FROM PUBLIC;

-- When the session last proved the person is present (a passkey assertion or a fresh email code).
ALTER TABLE sessions ADD COLUMN stepped_up_at timestamptz;

-- 'added', 'duplicate' (the credential id is registered, to anyone) or 'limit' (the user holds `p_max` already).
CREATE FUNCTION auth_passkey_add(p_id text, p_user_id text, p_credential_id text, p_public_key text,
  p_sign_count bigint, p_name text, p_now timestamptz, p_max integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM public.passkeys WHERE credential_id = p_credential_id) THEN
    RETURN 'duplicate';
  END IF;
  IF (SELECT count(*) FROM public.passkeys WHERE user_id = p_user_id) >= p_max THEN
    RETURN 'limit';
  END IF;
  INSERT INTO public.passkeys (id, user_id, credential_id, public_key, sign_count, name, created_at)
  VALUES (p_id, p_user_id, p_credential_id, p_public_key, p_sign_count, p_name, p_now);
  RETURN 'added';
END
$$;
REVOKE ALL ON FUNCTION auth_passkey_add(text, text, text, text, bigint, text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkey_add(text, text, text, text, bigint, text, timestamptz, integer) TO ar_app;

CREATE FUNCTION auth_passkey_list(p_user_id text)
RETURNS TABLE (id text, name text, credential_id text, created_at timestamptz, last_used_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT p.id, p.name, p.credential_id, p.created_at, p.last_used_at
  FROM public.passkeys p WHERE p.user_id = p_user_id ORDER BY p.created_at, p.id
$$;
REVOKE ALL ON FUNCTION auth_passkey_list(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkey_list(text) TO ar_app;

-- True when the user's own passkey was removed.
CREATE FUNCTION auth_passkey_remove(p_user_id text, p_id text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  DELETE FROM public.passkeys WHERE id = p_id AND user_id = p_user_id;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count > 0;
END
$$;
REVOKE ALL ON FUNCTION auth_passkey_remove(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkey_remove(text, text) TO ar_app;

-- A credential of this user (never another's).
CREATE FUNCTION auth_passkey_find(p_user_id text, p_credential_id text)
RETURNS TABLE (id text, public_key text, sign_count bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT p.id, p.public_key, p.sign_count FROM public.passkeys p
  WHERE p.user_id = p_user_id AND p.credential_id = p_credential_id
$$;
REVOKE ALL ON FUNCTION auth_passkey_find(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkey_find(text, text) TO ar_app;

-- Records a use, only while the stored counter is still `p_old_count`: two uses of one assertion cannot both pass.
CREATE FUNCTION auth_passkey_use(p_user_id text, p_id text, p_old_count bigint, p_new_count bigint, p_now timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  UPDATE public.passkeys SET sign_count = p_new_count, last_used_at = p_now
  WHERE id = p_id AND user_id = p_user_id AND sign_count = p_old_count;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count > 0;
END
$$;
REVOKE ALL ON FUNCTION auth_passkey_use(text, text, bigint, bigint, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkey_use(text, text, bigint, bigint, timestamptz) TO ar_app;

CREATE FUNCTION auth_challenge_issue(p_user_id text, p_purpose text, p_challenge text, p_now timestamptz,
  p_ttl_seconds integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  INSERT INTO public.webauthn_challenges (user_id, purpose, challenge, expires_at)
  VALUES (p_user_id, p_purpose, p_challenge, p_now + make_interval(secs => p_ttl_seconds))
  ON CONFLICT (user_id, purpose) DO UPDATE SET challenge = EXCLUDED.challenge, expires_at = EXCLUDED.expires_at;
END
$$;
REVOKE ALL ON FUNCTION auth_challenge_issue(text, text, text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_challenge_issue(text, text, text, timestamptz, integer) TO ar_app;

-- Spends the challenge if it is the user's open one for the purpose and has not expired.
CREATE FUNCTION auth_challenge_consume(p_user_id text, p_purpose text, p_challenge text, p_now timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  DELETE FROM public.webauthn_challenges
  WHERE user_id = p_user_id AND purpose = p_purpose AND challenge = p_challenge AND expires_at > p_now;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count > 0;
END
$$;
REVOKE ALL ON FUNCTION auth_challenge_consume(text, text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_challenge_consume(text, text, text, timestamptz) TO ar_app;

CREATE FUNCTION auth_session_step_up(p_session_id text, p_now timestamptz)
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  UPDATE public.sessions SET stepped_up_at = p_now WHERE id = p_session_id AND revoked_at IS NULL
$$;
REVOKE ALL ON FUNCTION auth_session_step_up(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_step_up(text, timestamptz) TO ar_app;

-- True while the live session stepped up within the last `p_window_seconds`.
CREATE FUNCTION auth_session_stepped_up(p_session_id text, p_now timestamptz, p_window_seconds integer)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.sessions s
    WHERE s.id = p_session_id AND s.revoked_at IS NULL AND s.expires_at > p_now
      AND s.stepped_up_at IS NOT NULL AND s.stepped_up_at > p_now - make_interval(secs => p_window_seconds)
  )
$$;
REVOKE ALL ON FUNCTION auth_session_stepped_up(text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_stepped_up(text, timestamptz, integer) TO ar_app;
