import type { Metadata } from "next";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { PasskeySignIn } from "@/features/onboarding/passkey-sign-in.tsx";
import { SignInForm } from "@/features/onboarding/sign-in-form.tsx";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("signin.title") };

// `/sign-in` — sign in by email and code (slice 24a). It never redirects on its own: it is where a session the API
// stopped accepting ends up, so it must stay reachable with a stale cookie.
export default async function SignInPage({ searchParams }: PageProps<"/sign-in">) {
  const expired = (await searchParams).reason === "expired";

  return (
    <AppShell width="narrow">
      <PageHeader title={t("signin.title")} />
      {expired ? (
        <p data-testid="signin-notice" className="rounded-card border border-sev-medium p-3">
          {t("signin.expired")}
        </p>
      ) : null}
      <p className="text-fg-muted">{t("signin.lead")}</p>
      <SignInForm />
      <PasskeySignIn />
    </AppShell>
  );
}
