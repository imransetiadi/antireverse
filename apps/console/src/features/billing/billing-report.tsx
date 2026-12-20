import type { BillingResponse, Plan } from "@antireverse/protocol";
import { formatCount } from "@/lib/format.ts";
import { t } from "@/lib/t.ts";
import { formatMinutes, monthName } from "../usage/query.ts";

const idr = (amount: number): string => `Rp ${new Intl.NumberFormat("en-US").format(amount)}`;

/** One meter: what was used, what the plan includes, and by how much it is over. Capped devices are a lower bound. */
function Meter({
  label,
  used,
  included,
  shown,
  testId,
}: {
  label: string;
  used: number;
  included: number;
  shown: string;
  testId: string;
}) {
  const over = used - included;
  const includedText = formatCount(included);
  return (
    <div data-testid={testId} className="flex flex-col gap-1 rounded-card border border-border bg-surface p-3">
      <dt className="body-4 text-fg-muted">{label}</dt>
      <dd className="heading-3 text-fg tabular-nums">{shown}</dd>
      <dd className={over > 0 ? "body-5 text-sev-medium" : "body-5 text-fg-muted"}>
        {over > 0
          ? t("billing.usage.over", { used: shown, included: includedText, over: formatCount(over) })
          : t("billing.usage.of", { used: shown, included: includedText })}
      </dd>
    </div>
  );
}

function PlanCard({ plan, current }: { plan: Plan; current: boolean }) {
  return (
    <li
      data-testid="billing-plan"
      aria-current={current ? "true" : undefined}
      className="flex flex-col gap-1 rounded-card border border-border bg-surface p-3"
    >
      <h3 className="heading-5">
        {plan.name}
        {current ? <span className="ms-2 caption-1 text-fg-muted">{t("billing.plans.current")}</span> : null}
      </h3>
      <p className="body-4 text-fg">
        {plan.price_idr === 0 ? t("billing.price.free") : t("billing.price", { price: idr(plan.price_idr) })}
      </p>
      <p className="body-5 text-fg-muted">
        {t("billing.plans.included", {
          requests: formatCount(plan.included.requests),
          apps: formatCount(plan.included.apps),
          devices: formatCount(plan.included.guard_devices),
          minutes: formatCount(plan.included.sandbox_minutes),
        })}
      </p>
      {plan.price_idr === 0 ? null : (
        <p className="body-5 text-fg-muted">
          {t("billing.plans.overage", {
            perRequests: idr(plan.overage_idr.per_1000_requests),
            perMinute: idr(plan.overage_idr.per_sandbox_minute),
          })}
        </p>
      )}
    </li>
  );
}

/** Settings → Billing (slice 29a): the plan, whether its figures are final, this month's usage, the plans on offer. */
export function BillingReport({ billing }: { billing: BillingResponse }) {
  const { plan, subscription, usage } = billing;
  const devices = formatCount(usage.guard_devices.used);
  return (
    <>
      <section className="flex flex-col gap-2" aria-labelledby="billing-plan-title">
        <h2 id="billing-plan-title" className="heading-4">
          {t("billing.plan.label")}
        </h2>
        <p data-testid="billing-current" className="body-4 text-fg">
          {subscription === null
            ? t("billing.plan.free", { name: plan.name })
            : t("billing.plan.subscribed", {
                name: plan.name,
                status: t(`billing.status.${subscription.status}`),
                start: subscription.period_start,
                end: subscription.period_end,
              })}
        </p>
        <p data-testid="billing-figures" className="body-5 text-fg-muted">
          {billing.figures_confirmed ? t("billing.confirmed") : t("billing.placeholder")}
        </p>
      </section>
      <section className="flex flex-col gap-3" aria-labelledby="billing-usage-title">
        <h2 id="billing-usage-title" className="heading-4">
          {t("billing.usage.title", { month: monthName(billing.month) })}
        </h2>
        <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Meter
            testId="billing-requests"
            label={t("billing.usage.requests")}
            used={usage.requests.used}
            included={usage.requests.included}
            shown={formatCount(usage.requests.used)}
          />
          <Meter
            testId="billing-apps"
            label={t("billing.usage.apps")}
            used={usage.apps.used}
            included={usage.apps.included}
            shown={formatCount(usage.apps.used)}
          />
          <Meter
            testId="billing-devices"
            label={t("billing.usage.devices")}
            used={usage.guard_devices.used}
            included={usage.guard_devices.included}
            shown={usage.guard_devices.capped ? t("billing.usage.devices.atLeast", { count: devices }) : devices}
          />
          <Meter
            testId="billing-minutes"
            label={t("billing.usage.minutes")}
            used={usage.sandbox_minutes.used}
            included={usage.sandbox_minutes.included}
            shown={formatMinutes(usage.sandbox_minutes.used)}
          />
        </dl>
      </section>
      <section className="flex flex-col gap-3" aria-labelledby="billing-plans-title">
        <h2 id="billing-plans-title" className="heading-4">
          {t("billing.plans.title")}
        </h2>
        <ul className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {billing.plans.map((entry) => (
            <PlanCard key={entry.key} plan={entry} current={entry.key === plan.key} />
          ))}
        </ul>
      </section>
    </>
  );
}
