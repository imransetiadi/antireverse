-- Slice 24c1: roles Admin and Viewer, and invitations.
--
-- A membership now carries one of three roles. The request role may change a role and remove a member of its own
-- Organization (row-level security scopes both); who may, and the rule that an Organization keeps an Owner, are the
-- API's (one gate each, tested there).
--
-- An invitation is a pending record: an Organization, the address invited, the role (never `owner`), who invited and
-- when it ends. It carries no token and is not mailed: the invitee signs in with that address (the sign-in code is the
-- proof they control it) and answers it. The invitee is in no tenant yet, so they find and answer their invitations
-- through two definer functions keyed by their own user id, which match the invitation's address to the user's own.

ALTER TABLE memberships DROP CONSTRAINT memberships_role_check,
  ADD CONSTRAINT memberships_role_check CHECK (role IN ('owner', 'admin', 'viewer'));
GRANT UPDATE (role), DELETE ON memberships TO ar_app;

CREATE TABLE invitations (
  id text PRIMARY KEY CHECK (id ~ '^inv_[0-9a-f]{24}$'),
  organization_id text NOT NULL REFERENCES organizations(id),
  email text NOT NULL CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254),
  role text NOT NULL CHECK (role IN ('admin', 'viewer')),
  invited_by text NOT NULL CHECK (invited_by ~ '^usr_[0-9a-f]{24}$'),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CHECK (expires_at > created_at),
  UNIQUE (organization_id, email)
);
CREATE INDEX invitations_by_email ON invitations (email);
GRANT SELECT, INSERT, UPDATE, DELETE ON invitations TO ar_app;
ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY invitations_tenant ON invitations
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- The unexpired invitations to the address of this user, across Organizations, oldest first.
CREATE FUNCTION auth_user_invitations(p_user_id text, p_now timestamptz)
RETURNS TABLE (id text, organization_id text, name text, role text, created_at timestamptz, expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT i.id, i.organization_id, o.name, i.role, i.created_at, i.expires_at
  FROM public.invitations i
  JOIN public.users u ON u.email = i.email
  JOIN public.organizations o ON o.id = i.organization_id
  WHERE u.id = p_user_id AND i.expires_at > p_now
  ORDER BY i.created_at, i.id
$$;
REVOKE ALL ON FUNCTION auth_user_invitations(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_user_invitations(text, timestamptz) TO ar_app;

-- Answers one invitation of the transaction's Organization for the user whose address it names: it is removed, and on
-- acceptance the membership is made with the invited role. Answers the Organization and role when the invitation was
-- the user's, live, and (on acceptance) made a membership; nothing otherwise: not theirs, not of this Organization,
-- ended, answered before, or the user is already a member (the invitation is then removed and the role is kept).
CREATE FUNCTION auth_invitation_respond(p_id text, p_user_id text, p_accept boolean, p_now timestamptz)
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
    RETURN QUERY SELECT v_invitation.organization_id, v_invitation.role;
  END IF;
END
$$;
REVOKE ALL ON FUNCTION auth_invitation_respond(text, text, boolean, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_invitation_respond(text, text, boolean, timestamptz) TO ar_app;
