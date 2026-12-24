import type { Metadata } from "next";
import Link from "next/link";
import { AppShell } from "@/components/app-shell.tsx";
import { ButtonLink } from "@/components/button.tsx";
import { EmptyState } from "@/components/empty-state.tsx";
import { NoAppAccess } from "@/components/no-app-access.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { loadAppHints } from "@/features/setup/load.ts";
import { SetupProgressLink } from "@/features/setup/setup-progress.tsx";
import { ShieldUpgradeLink } from "@/features/shield-version/notice.tsx";
import { shellSwitches } from "@/features/switches/load.ts";
import { listApps } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("apps.title") };

// `/apps` — the Organization's Apps, newest first, each with its set-up progress until all three steps are done.
export default async function AppsPage() {
  const { key, organization } = await requireSession();
  const { apps } = await listApps(key);
  // "Set up: n of 3" per App (slice 16), and whether it runs a Shield with a known hole (slice 56), asked for in
  // parallel; an App whose progress is unknown shows a plain link.
  const [hints, switches] = await Promise.all([
    Promise.all(apps.map((app) => loadAppHints(key, app.id))),
    // Slice 18i, step F: the kill switches in force, summed up for the Organization.
    shellSwitches(key),
  ]);
  const caption = t("apps.caption", { organization: organization.name });
  // An App is the Organization's to create: a Member, who reaches only the Apps shared with them, is not offered it.
  const scoped = organization.role === "member";
  const newApp = scoped ? undefined : <ButtonLink href={ROUTES.newApp}>{t("apps.new")}</ButtonLink>;

  return (
    <AppShell organization={organization} current="apps" switches={switches}>
      {/* Exactly one "New App": inside the empty state while there is no App, in the header afterwards. */}
      <PageHeader title={t("apps.title")} actions={apps.length === 0 ? undefined : newApp} />
      {apps.length === 0 ? (
        scoped ? (
          <NoAppAccess />
        ) : (
          <EmptyState action={newApp}>{t("apps.empty")}</EmptyState>
        )
      ) : (
        <section aria-label={caption} className="overflow-x-auto">
          <table className="w-full border-collapse text-start body-5">
            <caption className="sr-only">{caption}</caption>
            <thead>
              <tr className="border-border border-b">
                {(
                  [
                    "apps.col.name",
                    "apps.col.id",
                    "apps.col.setup",
                    "apps.col.feed",
                    "apps.col.policy",
                    "apps.col.builds",
                  ] as const
                ).map((column) => (
                  <th key={column} scope="col" className="h-10 px-3 text-start caption-1 text-fg-muted">
                    {t(column)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {apps.map((app, index) => (
                <tr key={app.id} data-testid="app-row" className="border-border border-b">
                  <th scope="row" className="h-10 px-3 py-2 text-start body-4">
                    {app.name}
                  </th>
                  <td className="px-3 py-2 code-3 text-fg-muted">{app.id}</td>
                  <td className="px-3 py-2">
                    <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
                      <SetupProgressLink appId={app.id} appName={app.name} done={hints[index]?.setupDone ?? null} />
                      <ShieldUpgradeLink
                        appId={app.id}
                        appName={app.name}
                        versions={hints[index]?.shieldVersions ?? null}
                      />
                    </span>
                  </td>
                  <td className="px-3 py-2">
                    <Link href={ROUTES.live(app.id)} aria-label={t("apps.live.for", { app: app.name })}>
                      {t("apps.live")}
                    </Link>
                  </td>
                  <td className="px-3 py-2">
                    <Link
                      href={ROUTES.policy(app.id)}
                      aria-label={t("apps.policy.for", { app: app.name })}
                      data-testid="app-policy-link"
                    >
                      {t("nav.policy")}
                    </Link>
                  </td>
                  <td className="px-3 py-2">
                    <Link
                      href={ROUTES.builds(app.id)}
                      aria-label={t("apps.builds.for", { app: app.name })}
                      data-testid="app-builds-link"
                    >
                      {t("nav.builds")}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </AppShell>
  );
}
