import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { StepUpPanel } from "@/features/security/step-up-panel.tsx";
import { ApiError, listPasskeys, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { readSessionToken } from "@/lib/session.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("stepup.title") };

interface StepUpProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

/** A path of this Console to go back to; anything else, including an address elsewhere, is the home page. */
function nextOf(value: string | string[] | undefined): string {
  const text = typeof value === "string" ? value : "";
  return /^\/(?![/\\])[\w\-./?=&%]*$/.test(text) && text.length <= 200 ? text : ROUTES.home;
}

// `/step-up?next=…` — confirms it is the person (slice 24b), by a passkey or a fresh email code, then goes back.
export default async function StepUpPage({ searchParams }: StepUpProps) {
  const { organization } = await requireSession();
  const token = await readSessionToken();
  if (!token) redirect(ROUTES.signIn);
  let hasPasskeys = false;
  try {
    hasPasskeys = (await listPasskeys(token)).passkeys.length > 0;
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (!(error instanceof ApiError)) throw error;
  }
  const next = nextOf((await searchParams).next);
  return (
    <AppShell organization={organization} current="security">
      <PageHeader title={t("stepup.title")} />
      <p className="text-fg-muted">{t("stepup.lead")}</p>
      <StepUpPanel next={next} hasPasskeys={hasPasskeys} />
    </AppShell>
  );
}
