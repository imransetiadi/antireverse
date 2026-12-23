import type { ApiKeysResponse } from "@antireverse/protocol";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { KeyList } from "@/features/keys/key-list.tsx";
import { MakeKeyForm } from "@/features/keys/make-key-form.tsx";
import { ApiError, DeletionPendingError, getMe, listApps, listKeys, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { readSessionToken } from "@/lib/session.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("keys.title") };

/** The keys, or null when the API could not list them. A session no longer accepted and a deletion leave. */
async function load(key: string): Promise<ApiKeysResponse["keys"] | null> {
  try {
    return (await listKeys(key)).keys;
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    if (error instanceof ApiError) return null;
    throw error;
  }
}

/** Whether the signed-in person is an Owner of this Organization: only an Owner makes and revokes keys. */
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

const NOTICES = ["revoked", "forbidden", "failed"] as const;

interface KeysProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

// `/settings/keys` — Settings → API keys (slice 24c2). Everyone in the Organization reads the keys (never a secret);
// an Owner also makes admin keys, shown once, and revokes them. What an action did comes back as `?notice=`.
export default async function KeysPage({ searchParams }: KeysProps) {
  const { key, organization } = await requireSession();
  const keys = await load(key);
  const owner = await isOwner(organization.id);
  const apps = await listApps(key)
    .then((listed) => listed.apps.map((app) => ({ id: app.id, name: app.name })))
    .catch((error: unknown) => {
      if (error instanceof ApiError) return [];
      throw error;
    });
  const asked = (await searchParams).notice;
  const notice = NOTICES.find((name) => name === asked);

  return (
    <AppShell organization={organization} current="keys">
      <PageHeader title={t("keys.title")} />
      <p className="text-fg-muted">{t("keys.lead")}</p>
      {notice === undefined ? null : (
        <p data-testid="keys-notice" role="status">
          {t(`keys.notice.${notice}` as const)}
        </p>
      )}
      {keys === null ? (
        <p data-testid="keys-unavailable" role="status">
          {t("keys.unavailable")}
        </p>
      ) : (
        <KeyList organization={organization.name} keys={keys} apps={apps} canManage={owner} at={Date.now()} />
      )}
      {owner ? <MakeKeyForm apps={apps} /> : null}
    </AppShell>
  );
}
