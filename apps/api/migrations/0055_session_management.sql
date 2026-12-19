-- Slice 24d: a person lists and ends their own sessions, and a session's token is replaced in place (rotation).
-- `sessions` has no grant for the request role: everything goes through these definer functions, which only ever
-- touch rows of the user they are given.

-- The user's live sessions (not revoked, not past the absolute expiry, not idle), newest use first.
CREATE FUNCTION auth_session_list(p_user_id text, p_now timestamptz, p_idle_seconds integer)
RETURNS TABLE (id text, created_at timestamptz, last_used_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT s.id, s.created_at, s.last_used_at, s.expires_at FROM public.sessions s
  WHERE s.user_id = p_user_id AND s.revoked_at IS NULL AND s.expires_at > p_now
    AND s.last_used_at > p_now - make_interval(secs => p_idle_seconds)
  ORDER BY s.last_used_at DESC, s.id
$$;
REVOKE ALL ON FUNCTION auth_session_list(text, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_list(text, timestamptz, integer) TO ar_app;

-- Ends one live session of the user; true when it was theirs and live.
CREATE FUNCTION auth_session_end(p_user_id text, p_session_id text, p_now timestamptz)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  UPDATE public.sessions SET revoked_at = p_now
  WHERE id = p_session_id AND user_id = p_user_id AND revoked_at IS NULL AND expires_at > p_now;
  RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION auth_session_end(text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_end(text, text, timestamptz) TO ar_app;

-- Ends every other live session of the user; how many ended.
CREATE FUNCTION auth_session_end_others(p_user_id text, p_keep_session_id text, p_now timestamptz)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  UPDATE public.sessions SET revoked_at = p_now
  WHERE user_id = p_user_id AND id <> p_keep_session_id AND revoked_at IS NULL AND expires_at > p_now;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END
$$;
REVOKE ALL ON FUNCTION auth_session_end_others(text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_end_others(text, text, timestamptz) TO ar_app;

-- Replaces the token hash of a live session of the user, only while it still holds `p_old_token_hash`: of two rotations
-- with the same token, one wins and the other finds nothing. The old token stops working at once. The absolute expiry
-- and the step-up mark stay. Answers the session's expiry, or nothing when no live session was rotated.
CREATE FUNCTION auth_session_rotate(p_user_id text, p_session_id text, p_old_token_hash text, p_new_token_hash text,
  p_now timestamptz)
RETURNS timestamptz
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  UPDATE public.sessions SET token_hash = p_new_token_hash, last_used_at = p_now
  WHERE id = p_session_id AND user_id = p_user_id AND token_hash = p_old_token_hash
    AND revoked_at IS NULL AND expires_at > p_now
  RETURNING expires_at
$$;
REVOKE ALL ON FUNCTION auth_session_rotate(text, text, text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_rotate(text, text, text, text, timestamptz) TO ar_app;
