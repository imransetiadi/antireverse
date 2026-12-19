-- Slice 24e (SC-IAM-01): a step-up remembers how it was made, so that an operator who requires passkeys of Owners and
-- Admins can refuse an email code for the sensitive acts. Sessions stepped up before this migration count as code.
ALTER TABLE sessions ADD COLUMN stepped_up_by text CHECK (stepped_up_by IN ('code', 'passkey'));

CREATE FUNCTION auth_session_step_up_by(p_session_id text, p_now timestamptz, p_method text)
RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
  UPDATE public.sessions SET stepped_up_at = p_now, stepped_up_by = p_method
  WHERE id = p_session_id AND revoked_at IS NULL
$$;
REVOKE ALL ON FUNCTION auth_session_step_up_by(text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_step_up_by(text, timestamptz, text) TO ar_app;

-- True while the live session stepped up within the window; when `p_method` is given, by that method.
CREATE FUNCTION auth_session_stepped_up_by(p_session_id text, p_now timestamptz, p_window_seconds integer,
  p_method text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.sessions s
    WHERE s.id = p_session_id AND s.revoked_at IS NULL AND s.expires_at > p_now
      AND s.stepped_up_at IS NOT NULL AND s.stepped_up_at > p_now - make_interval(secs => p_window_seconds)
      AND (p_method IS NULL OR s.stepped_up_by = p_method)
  )
$$;
REVOKE ALL ON FUNCTION auth_session_stepped_up_by(text, timestamptz, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_session_stepped_up_by(text, timestamptz, integer, text) TO ar_app;
