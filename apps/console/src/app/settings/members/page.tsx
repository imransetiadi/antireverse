import type { MembersResponse } from "@antireverse/protocol";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { MemberList } from "@/features/members/member-list.tsx";
import { ApiError, DeletionPendingError, listMembers, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

/** The members, or null when the API could not list them. A session no longer accepted and a deletion leave. */
async function loadMembers(key: string): Promise<MembersResponse["members"] | null> {
  try {
    return (await listMembers(key)).members;
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    if (error instanceof ApiError) return null;
    throw error;
  }
}

// `/settings/members` — Settings → Members (slice 24a, SCR-13 in part): who can sign in to the Organization, read
// only. Invitations and the roles Admin and Viewer are slice 24c.
export default async function MembersPage() {
  const { key, organization } = await requireSession();
  const members = await loadMembers(key);

  return (
    <AppShell organization={organization} current="members">
      <PageHeader title={t("members.title")} />
      <p className="text-fg-muted">{t("members.lead")}</p>
      {members === null ? (
        <p data-testid="members-unavailable" role="status">
          {t("members.unavailable")}
        </p>
      ) : (
        <MemberList organization={organization.name} members={members} />
      )}
    </AppShell>
  );
}
