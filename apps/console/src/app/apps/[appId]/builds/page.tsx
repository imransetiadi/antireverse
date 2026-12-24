import { ID_PATTERNS } from "@antireverse/protocol";
import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { AppNav } from "@/components/app-nav.tsx";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { BuildList } from "@/features/builds/build-list.tsx";
import { loadAppHints } from "@/features/setup/load.ts";
import { ShieldVersionNotice } from "@/features/shield-version/notice.tsx";
import { shellSwitches } from "@/features/switches/load.ts";
import { getApp, listBuilds, NotFoundError, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("builds.title") };

async function load(key: string, appId: string) {
  try {
    const [{ app }, { builds }] = await Promise.all([getApp(key, appId), listBuilds(key, appId)]);
    return { app, builds };
  } catch (error) {
    // Another Organization's App and an App that does not exist look the same.
    if (error instanceof NotFoundError) notFound();
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    throw error;
  }
}

// `/apps/[appId]/builds` — the Builds of one App, newest first. Each row links to the Build.
export default async function BuildsPage({ params }: PageProps<"/apps/[appId]/builds">) {
  const { key, organization } = await requireSession();
  const { appId } = await params;
  if (!ID_PATTERNS.app.test(appId)) notFound();
  // The set-up progress and the Shield versions are asked for beside the screen's own data (slices 16 and 56).
  const [{ app, builds }, { setupDone, shieldVersions }] = await Promise.all([
    load(key, appId),
    loadAppHints(key, appId),
  ]);

  // Slice 18i, step F: the kill switches in force, for the banner and the top bar.

  const switches = await shellSwitches(key, appId);

  return (
    <AppShell organization={organization} switches={switches}>
      <PageHeader eyebrow={app.name} title={t("builds.title")} />
      <AppNav appId={app.id} current="builds" setupDone={setupDone} />
      <ShieldVersionNotice appId={app.id} versions={shieldVersions} />
      <BuildList appId={app.id} appName={app.name} builds={builds} />
    </AppShell>
  );
}
