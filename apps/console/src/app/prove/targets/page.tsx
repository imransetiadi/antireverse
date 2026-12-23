import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { noAppAccessPage } from "@/components/no-app-access.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { AddTargetForm } from "@/features/prove/add-target-form.tsx";
import { TargetList } from "@/features/prove/target-list.tsx";
import { listTargets, UnauthorizedError } from "@/lib/api.ts";
import { loadAppChoices } from "@/lib/app-choices.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("targets.title") };

const SECTION = "flex flex-col gap-3";
const SECTION_TITLE = "heading-4";

// `/prove/targets` — the Organization's Verified Targets and the form that adds a host. Read from the API on
// every request.
export default async function TargetsPage() {
  const { key, organization } = await requireSession();
  let targets: Awaited<ReturnType<typeof listTargets>>["targets"];
  try {
    ({ targets } = await listTargets(key));
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    return noAppAccessPage(organization, error, { current: "targets", title: t("targets.title") });
  }

  const apps = await loadAppChoices(key);

  return (
    <AppShell organization={organization} current="targets">
      <PageHeader title={t("targets.title")} />
      <p className="text-fg-muted">{t("targets.lead")}</p>

      <section aria-labelledby="targets-list-title" className={SECTION}>
        <h2 id="targets-list-title" className={SECTION_TITLE}>
          {t("targets.list.title")}
        </h2>
        <TargetList targets={targets} apps={apps} />
      </section>

      <section aria-labelledby="targets-add-title" className={SECTION}>
        <h2 id="targets-add-title" className={SECTION_TITLE}>
          {t("targets.add.title")}
        </h2>
        <AddTargetForm apps={apps} scoped={organization.role === "member"} />
      </section>
    </AppShell>
  );
}
