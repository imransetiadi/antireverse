import type { BillingResponse } from "@antireverse/protocol";
import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { AppShell } from "@/components/app-shell.tsx";
import { PageHeader } from "@/components/page-header.tsx";
import { BillingReport } from "@/features/billing/billing-report.tsx";
import { ApiError, DeletionPendingError, getBilling, RateLimitedError, UnauthorizedError } from "@/lib/api.ts";
import { requireSession } from "@/lib/guard.ts";
import { ROUTES } from "@/lib/routes.ts";
import { t } from "@/lib/t.ts";

export const metadata: Metadata = { title: t("billing.title") };

type Loaded = { kind: "billing"; billing: BillingResponse } | { kind: "limited" } | { kind: "unavailable" };

/** The plan and the month's usage, or why they are not shown. A key no longer accepted and a pending deletion leave the page. */
async function loadBilling(key: string): Promise<Loaded> {
  try {
    return { kind: "billing", billing: await getBilling(key) };
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    if (error instanceof RateLimitedError) return { kind: "limited" };
    if (error instanceof ApiError) return { kind: "unavailable" };
    throw error;
  }
}

// `/settings/billing` — Settings → Billing (slice 29a, FR-CON-08): the Organization's plan, whether the plan's figures
// are final, this month's usage against what the plan includes, and the plans on offer. Read-only: a plan is set by the
// payment path (slice 29b).
export default async function BillingPage() {
  const { key, organization } = await requireSession();
  const loaded = await loadBilling(key);
  return (
    <AppShell organization={organization} current="billing">
      <PageHeader title={t("billing.title")} />
      <p className="max-w-3xl text-fg-muted">{t("billing.lead")}</p>
      {loaded.kind === "limited" ? (
        <p role="status" data-testid="billing-limited" className="max-w-3xl body-4 text-fg">
          {t("billing.limited")}
        </p>
      ) : null}
      {loaded.kind === "unavailable" ? (
        <p role="alert" data-testid="billing-unavailable" className="max-w-3xl body-4 text-fg">
          {t("billing.unavailable")}
        </p>
      ) : null}
      {loaded.kind === "billing" ? <BillingReport billing={loaded.billing} /> : null}
    </AppShell>
  );
}
