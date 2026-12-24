import { ID_PATTERNS } from "@antireverse/protocol";
import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { AppNav } from "@/components/app-nav.tsx";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { FindingFilters } from "@/features/findings/finding-filters.tsx";
import { FindingList } from "@/features/findings/finding-list.tsx";
import { type FindingQuery, findingFilterFrom, findingQueryFrom } from "@/features/findings/query.ts";
import { loadAppHints } from "@/features/setup/load.ts";
import { ShieldVersionNotice } from "@/features/shield-version/notice.tsx";
import { shellSwitches } from "@/features/switches/load.ts";
import { getApp, listFindings, NotFoundError, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("title.appFindings") };

async function load(key: string, appId: string, query: FindingQuery) {
  try {
    const [{ app }, { findings, advisories }] = await Promise.all([
      getApp(key, appId),
      listFindings(key, findingFilterFrom(query, appId)),
    ]);
    return { app, findings, advisories };
  } catch (error) {
    // Another Organization's App and an App that does not exist look the same.
    if (error instanceof NotFoundError) notFound();
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    throw error;
  }
}

// `/apps/[appId]/findings?severity=&status=&source=&advisory=&build=` — the Findings of one App, newest first.
export default async function AppFindingsPage({ params, searchParams }: PageProps<"/apps/[appId]/findings">) {
  const { key, organization } = await requireSession();
  const { appId } = await params;
  if (!ID_PATTERNS.app.test(appId)) notFound();
  const query = findingQueryFrom(await searchParams);
  // The set-up progress and the Shield versions are asked for beside the screen's own data (slices 16 and 56).
  const [{ app, findings, advisories }, { setupDone, shieldVersions }] = await Promise.all([
    load(key, appId, query),
    loadAppHints(key, appId),
  ]);

  // Slice 18i, step F: the kill switches in force, for the banner and the top bar.

  const switches = await shellSwitches(key, appId);

  return (
    <AppShell organization={organization} switches={switches}>
      <PageHeader eyebrow={app.name} title={t("findings.title")} />
      <AppNav appId={app.id} current="findings" setupDone={setupDone} />
      <ShieldVersionNotice appId={app.id} versions={shieldVersions} />
      <FindingFilters query={query} href={(next) => ROUTES.appFindings(app.id, next)} />
      <FindingList
        findings={findings}
        advisories={advisories}
        query={query}
        clearHref={ROUTES.appFindings(app.id)}
        caption={t("findings.caption.app", { app: app.name })}
      />
    </AppShell>
  );
}
