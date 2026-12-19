import type { InvitationsResponse, MembersResponse } from "@antireverse/protocol";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { InvitationList } from "@/features/members/invitation-list.tsx";
import { InviteForm } from "@/features/members/invite-form.tsx";
import { MemberList } from "@/features/members/member-list.tsx";
import { ApiError, DeletionPendingError, getMe, listInvitations, listMembers, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { readSessionToken } from "@/lib/session.ts";
import { t } from "@/lib/t.ts";

interface Loaded {
  members: MembersResponse["members"];
  invitations: InvitationsResponse["invitations"];
}

/** The members and invitations, or null when the API could not list them. A session no longer accepted and a deletion leave. */
async function load(key: string): Promise<Loaded | null> {
  try {
    const [members, invitations] = await Promise.all([listMembers(key), listInvitations(key)]);
    return { members: members.members, invitations: invitations.invitations };
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    if (error instanceof ApiError) return null;
    throw error;
  }
}

/** Whether the signed-in person is an Owner of this Organization: only an Owner manages members. */
async function isOwner(organizationId: string): Promise<boolean> {
  const token = await readSessionToken();
  if (!token) return false;
  try {
    const me = await getMe(token);
    return me.organizations.some((organization) => organization.id === organizationId && organization.role === "owner");
  } catch (error) {
    if (error instanceof ApiError) return false;
    throw error;
  }
}

const NOTICES = [
  "invited",
  "revoked",
  "role",
  "removed",
  "passkeys-reset",
  "already-member",
  "limit",
  "last-owner",
  "forbidden",
  "invalid",
  "failed",
] as const;

interface MembersProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

// `/settings/members` — Settings → Members (SCR-13). Everyone in the Organization reads the members; an Owner also
// invites, changes roles, removes and revokes (slice 24c1). What an action did comes back as `?notice=`.
export default async function MembersPage({ searchParams }: MembersProps) {
  const { key, organization } = await requireSession();
  const loaded = await load(key);
  const owner = await isOwner(organization.id);
  const asked = (await searchParams).notice;
  const notice = NOTICES.find((name) => name === asked);

  return (
    <AppShell organization={organization} current="members">
      <PageHeader title={t("members.title")} />
      <p className="text-fg-muted">{t("members.lead")}</p>
      {notice === undefined ? null : (
        <p data-testid="members-notice" role="status">
          {t(`members.notice.${notice}` as const)}
        </p>
      )}
      {loaded === null ? (
        <p data-testid="members-unavailable" role="status">
          {t("members.unavailable")}
        </p>
      ) : (
        <>
          <MemberList organization={organization.name} members={loaded.members} canManage={owner} />
          <InvitationList organization={organization.name} invitations={loaded.invitations} canManage={owner} />
          {owner ? <InviteForm /> : null}
        </>
      )}
    </AppShell>
  );
}
