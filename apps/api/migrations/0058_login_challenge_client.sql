-- Slice 24j: the per-client limit of passkey sign-in challenges lives in the database, so that it holds across API
-- processes. A challenge row now names the client network (the prefix the sign-in codes already keep, never a full
-- address); the limit is the number of live challenges of one client. A used challenge is deleted, so it frees its slot.
ALTER TABLE webauthn_login_challenges ADD COLUMN client text NOT NULL DEFAULT 'unknown';

DROP FUNCTION auth_login_challenge_issue(text, timestamptz, integer, integer);

-- Stores a new challenge unless `p_max` live ones are open already, or `p_max_client` of this client's (false then).
-- Removes the expired. The client count is not locked against another process asking at the same instant: the limit
-- is a brake, and may be passed by a few.
CREATE FUNCTION auth_login_challenge_issue(
  p_challenge text, p_now timestamptz, p_ttl_seconds integer, p_max integer, p_client text, p_max_client integer
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  DELETE FROM public.webauthn_login_challenges WHERE expires_at <= p_now;
  IF (SELECT count(*) FROM public.webauthn_login_challenges) >= p_max THEN
    RETURN false;
  END IF;
  IF (SELECT count(*) FROM public.webauthn_login_challenges WHERE client = p_client) >= p_max_client THEN
    RETURN false;
  END IF;
  INSERT INTO public.webauthn_login_challenges (challenge, expires_at, client)
  VALUES (p_challenge, p_now + make_interval(secs => p_ttl_seconds), p_client);
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION auth_login_challenge_issue(text, timestamptz, integer, integer, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_login_challenge_issue(text, timestamptz, integer, integer, text, integer) TO ar_app;
