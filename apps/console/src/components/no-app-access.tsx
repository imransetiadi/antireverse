import type { ReactElement } from "react";
import { ApiError, DeletionPendingError } from "@/lib/api.ts";
import type { SessionOrganization } from "@/lib/guard.ts";
import { t } from "@/lib/t.ts";
import { AppShell, type ShellSection } from "./app-shell.tsx";
import { EmptyState } from "./empty-state.tsx";
import { PageHeader } from "./page-header.tsx";

/** What a Member without a grant reads in place of a list: no App is shared with them, and whom to ask. */
export function NoAppAccess() {
  return (
    <div data-testid="no-app-access">
      <EmptyState>{t("noAppAccess")}</EmptyState>
    </div>
  );
}

/** Whether the API refused a read because the person is a Member without the grant it takes (slice 26i). */
export function refusedToMember(organization: SessionOrganization, error: unknown): boolean {
  return (
    organization.role === "member" &&
    error instanceof ApiError &&
    error.status === 403 &&
    !(error instanceof DeletionPendingError)
  );
}

/**
 * The page a list shows when its read failed: for a Member without a grant, that no App is shared with them; any other
 * failure is thrown on to the error screen.
 */
export function noAppAccessPage(
  organization: SessionOrganization,
  error: unknown,
  page: { current: ShellSection; title: string },
): ReactElement {
  if (!refusedToMember(organization, error)) throw error;
  return (
    <AppShell organization={organization} current={page.current}>
      <PageHeader title={page.title} />
      <NoAppAccess />
    </AppShell>
  );
}
