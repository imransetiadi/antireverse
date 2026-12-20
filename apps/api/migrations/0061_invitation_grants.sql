-- Slice 26d: an invitation can carry per-App grants.
--
-- A person can be invited as `member` (slice 26a): no access by itself. The invitation then lists the Apps the person
-- gets on joining, as a jsonb array of {app_id, role} (role `admin` or `viewer`). The API checks at invite time that each
-- App is the Organization's; accepting copies the grants in the same statement flow that makes the membership, for the
-- Apps that still exist, and only when the membership is made now (a person who is already a member gets nothing).

ALTER TABLE invitations DROP CONSTRAINT invitations_role_check,
  ADD CONSTRAINT invitations_role_check CHECK (role IN ('admin', 'viewer', 'member'));
ALTER TABLE invitations ADD COLUMN grants jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(grants) = 'array');

CREATE OR REPLACE FUNCTION auth_invitation_respond(p_id text, p_user_id text, p_accept boolean, p_now timestamptz)
RETURNS TABLE (organization_id text, role text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
#variable_conflict use_column
DECLARE
  v_tenant text := NULLIF(current_setting('app.tenant_id', true), '');
  v_invitation public.invitations%ROWTYPE;
  v_added integer;
BEGIN
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;
  SELECT i.* INTO v_invitation
  FROM public.invitations i JOIN public.users u ON u.email = i.email
  WHERE i.id = p_id AND u.id = p_user_id AND i.organization_id = v_tenant AND i.expires_at > p_now
  FOR UPDATE OF i;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  DELETE FROM public.invitations WHERE id = v_invitation.id;
  IF NOT p_accept THEN
    RETURN QUERY SELECT v_invitation.organization_id, v_invitation.role;
    RETURN;
  END IF;
  INSERT INTO public.memberships (organization_id, user_id, role, created_at)
  VALUES (v_invitation.organization_id, p_user_id, v_invitation.role, p_now)
  ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS v_added = ROW_COUNT;
  IF v_added = 1 THEN
    IF v_invitation.role = 'member' THEN
      INSERT INTO public.app_grants (organization_id, user_id, app_id, role, granted_by, created_at)
      SELECT v_invitation.organization_id, p_user_id, a.id, g.role, v_invitation.invited_by, p_now
      FROM jsonb_to_recordset(v_invitation.grants) AS g(app_id text, role text)
      JOIN public.apps a ON a.id = g.app_id AND a.organization_id = v_invitation.organization_id
      WHERE g.role IN ('admin', 'viewer')
      ON CONFLICT DO NOTHING;
    END IF;
    RETURN QUERY SELECT v_invitation.organization_id, v_invitation.role;
  END IF;
END
$$;
