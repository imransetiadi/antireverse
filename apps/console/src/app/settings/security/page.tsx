import type { PasskeysResponse, SessionsResponse } from "@antireverse/protocol";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { AddPasskey } from "@/features/security/add-passkey.tsx";
import { PasskeyList } from "@/features/security/passkey-list.tsx";
import { SessionList } from "@/features/security/session-list.tsx";
import { ApiError, DeletionPendingError, listPasskeys, listSessions, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { readSessionToken } from "@/lib/session.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("security.title") };

const NOTICES = ["removed", "ended", "endedOthers", "failed"] as const;

interface SecurityProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

// `/settings/security` — Settings → Security (slice 24b): the signed-in person's own passkeys. They are the person's, not
// the Organization's, so the page takes the session token alone.
export default async function SecurityPage({ searchParams }: SecurityProps) {
  const { organization } = await requireSession();
  const token = await readSessionToken();
  if (!token) redirect(ROUTES.signIn);
  let passkeys: PasskeysResponse["passkeys"] | null = null;
  let required = false;
  let sessions: SessionsResponse["sessions"] | null = null;
  try {
    const listed = await listPasskeys(token);
    passkeys = listed.passkeys;
    required = listed.required;
    sessions = (await listSessions(token)).sessions;
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    if (!(error instanceof ApiError)) throw error;
  }
  const asked = (await searchParams).notice;
  const notice = NOTICES.find((name) => name === asked);

  return (
    <AppShell organization={organization} current="security">
      <PageHeader title={t("security.title")} />
      <p className="text-fg-muted">{t("security.lead")}</p>
      {notice === undefined ? null : (
        <p data-testid="security-notice" role="status">
          {t(`security.notice.${notice}` as const)}
        </p>
      )}
      {required && passkeys !== null ? (
        <p data-testid="passkeys-required" role="status">
          {t(passkeys.length === 0 ? "security.required.missing" : "security.required.have")}
        </p>
      ) : null}
      <section aria-labelledby="passkeys" className="flex flex-col gap-3">
        <h2 id="passkeys" className="heading-6">
          {t("security.passkeys.title")}
        </h2>
        {passkeys === null ? (
          <p data-testid="passkeys-unavailable" role="status">
            {t("security.error.failed")}
          </p>
        ) : (
          <PasskeyList passkeys={passkeys} />
        )}
      </section>
      <AddPasskey />
      <section aria-labelledby="sessions" className="flex flex-col gap-3">
        <h2 id="sessions" className="heading-6">
          {t("security.sessions.title")}
        </h2>
        {sessions === null ? (
          <p data-testid="sessions-unavailable" role="status">
            {t("security.error.failed")}
          </p>
        ) : (
          <SessionList sessions={sessions} />
        )}
      </section>
    </AppShell>
  );
}
