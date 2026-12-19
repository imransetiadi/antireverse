-- Slice 24k: an Owner resets a member's passkeys (a lost device). A passkey belongs to the person, not to an
-- Organization, so the reset is allowed only for a person whose one membership is in the Owner's Organization: with
-- another one, the reset would reach into it. The membership check and the removal are one statement here, so they
-- cannot interleave with a membership change. Removes every passkey of the user and ends their live sessions.
-- `outcome` is `reset`, `not-member` (not a member of `p_organization_id`) or `other-organization`.
CREATE FUNCTION auth_passkeys_reset(p_organization_id text, p_user_id text, p_now timestamptz)
RETURNS TABLE (outcome text, passkeys_removed integer, sessions_ended integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_passkeys integer;
  v_sessions integer;
BEGIN
  -- Locks the person's memberships so that a concurrent invitation accepted elsewhere waits for this one.
  PERFORM 1 FROM public.memberships WHERE user_id = p_user_id FOR UPDATE;
  IF NOT EXISTS (
    SELECT 1 FROM public.memberships WHERE organization_id = p_organization_id AND user_id = p_user_id
  ) THEN
    RETURN QUERY SELECT 'not-member'::text, 0, 0;
    RETURN;
  END IF;
  IF (SELECT count(*) FROM public.memberships WHERE user_id = p_user_id) > 1 THEN
    RETURN QUERY SELECT 'other-organization'::text, 0, 0;
    RETURN;
  END IF;
  DELETE FROM public.passkeys WHERE user_id = p_user_id;
  GET DIAGNOSTICS v_passkeys = ROW_COUNT;
  DELETE FROM public.webauthn_challenges WHERE user_id = p_user_id;
  UPDATE public.sessions SET revoked_at = p_now
  WHERE user_id = p_user_id AND revoked_at IS NULL AND expires_at > p_now;
  GET DIAGNOSTICS v_sessions = ROW_COUNT;
  RETURN QUERY SELECT 'reset'::text, v_passkeys, v_sessions;
END
$$;
REVOKE ALL ON FUNCTION auth_passkeys_reset(text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_passkeys_reset(text, text, timestamptz) TO ar_app;
