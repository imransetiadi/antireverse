-- Slice 24g: signing in with a discoverable passkey. The person is not known when the challenge is issued, so these
-- challenges belong to nobody: single use, short, and capped in number so that the unauthenticated route cannot fill
-- the table. No grant for the request role: definer functions only.
CREATE TABLE webauthn_login_challenges (
  challenge text PRIMARY KEY,
  expires_at timestamptz NOT NULL
);
REVOKE ALL ON webauthn_login_challenges FROM PUBLIC;

-- Stores a new challenge unless `p_max` live ones are open already (false then). Removes the expired.
CREATE FUNCTION auth_login_challenge_issue(p_challenge text, p_now timestamptz, p_ttl_seconds integer, p_max integer)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  DELETE FROM public.webauthn_login_challenges WHERE expires_at <= p_now;
  IF (SELECT count(*) FROM public.webauthn_login_challenges) >= p_max THEN
    RETURN false;
  END IF;
  INSERT INTO public.webauthn_login_challenges (challenge, expires_at)
  VALUES (p_challenge, p_now + make_interval(secs => p_ttl_seconds));
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION auth_login_challenge_issue(text, timestamptz, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_login_challenge_issue(text, timestamptz, integer, integer) TO ar_app;

-- Spends the challenge if it is open and has not expired.
CREATE FUNCTION auth_login_challenge_consume(p_challenge text, p_now timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  DELETE FROM public.webauthn_login_challenges WHERE challenge = p_challenge AND expires_at > p_now;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count > 0;
END
$$;
REVOKE ALL ON FUNCTION auth_login_challenge_consume(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_login_challenge_consume(text, timestamptz) TO ar_app;
