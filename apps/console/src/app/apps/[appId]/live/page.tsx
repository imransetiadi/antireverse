import { ID_PATTERNS, LIMITS } from "@antireverse/protocol";
import type { Metadata } from "next";
import { notFound, redirect } from "next/navigation";
import { AppNav } from "@/components/app-nav.tsx";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { LiveFeed } from "@/features/live-feed/live-feed.tsx";
import { feedPatchTitles } from "@/features/patches/load.ts";
import { loadAppHints } from "@/features/setup/load.ts";
import { ShieldVersionNotice } from "@/features/shield-version/notice.tsx";
import { shellSwitches } from "@/features/switches/load.ts";
import { getApp, listEvents, NotFoundError, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("live.title") };

async function load(key: string, appId: string) {
  try {
    const [{ app }, { events }] = await Promise.all([getApp(key, appId), listEvents(key, appId, LIMITS.listDefault)]);
    // To name the patch of a Decision: the titles of each Environment the feed shows.
    return { app, events, titles: await feedPatchTitles(key, appId, events) };
  } catch (error) {
    // Another Organization's App and an App that does not exist look the same.
    if (error instanceof NotFoundError) notFound();
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    throw error;
  }
}

// `/apps/[appId]/live` — the live feed of one App. The server renders the latest Events; the browser
// then follows the stream through the Console's proxy.
export default async function LivePage({ params }: PageProps<"/apps/[appId]/live">) {
  const { key, organization } = await requireSession();
  const { appId } = await params;
  if (!ID_PATTERNS.app.test(appId)) notFound();
  // The set-up progress and the Shield versions are asked for beside the screen's own data (slices 16 and 56).
  const [{ app, events, titles }, { setupDone, shieldVersions }] = await Promise.all([
    load(key, appId),
    loadAppHints(key, appId),
  ]);

  // Slice 18i, step F: the kill switches in force, for the banner and the top bar.

  const switches = await shellSwitches(key, appId);

  return (
    <AppShell organization={organization} switches={switches}>
      <PageHeader eyebrow={app.name} title={t("live.title")} />
      <AppNav appId={app.id} current="live" setupDone={setupDone} />
      <ShieldVersionNotice appId={app.id} versions={shieldVersions} />
      <LiveFeed appId={app.id} appName={app.name} initialEvents={events} patchTitles={titles} />
    </AppShell>
  );
}
