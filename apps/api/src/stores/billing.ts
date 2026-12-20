import { type BillingResponse, type Plan, type Subscription, usageMonthOf } from "@antireverse/protocol";
import type { Queryable } from "../db/db.ts";
import { usageOfMonth } from "./usage.ts";

interface PlanRow {
  key: string;
  name: string;
  price_idr: string;
  included_requests: string;
  included_apps: number;
  included_guard_devices: string;
  included_sandbox_minutes: number;
  overage_idr_per_1000_requests: string;
  overage_idr_per_sandbox_minute: string;
  figures_confirmed: boolean;
}

const toPlan = (row: PlanRow): Plan => ({
  key: row.key,
  name: row.name,
  price_idr: Number(row.price_idr),
  included: {
    requests: Number(row.included_requests),
    apps: row.included_apps,
    guard_devices: Number(row.included_guard_devices),
    sandbox_minutes: row.included_sandbox_minutes,
  },
  overage_idr: {
    per_1000_requests: Number(row.overage_idr_per_1000_requests),
    per_sandbox_minute: Number(row.overage_idr_per_sandbox_minute),
  },
});

/** Every plan, cheapest first. */
export async function listPlans(q: Queryable): Promise<{ plan: Plan; confirmed: boolean }[]> {
  const { rows } = await q.query<PlanRow>("SELECT * FROM plans ORDER BY position");
  return rows.map((row) => ({ plan: toPlan(row), confirmed: row.figures_confirmed }));
}

/** The Organization's plan: its subscription's, else Free. */
export async function planOf(
  q: Queryable,
  organizationId: string,
): Promise<{ plan: Plan; confirmed: boolean; subscription: Subscription | null }> {
  const { rows } = await q.query<
    PlanRow & { status: "active" | "grace" | null; period_start: string | null; period_end: string | null }
  >(
    `SELECT p.*, s.status, to_char(s.period_start, 'YYYY-MM-DD') AS period_start,
            to_char(s.period_end, 'YYYY-MM-DD') AS period_end
     FROM plans p
     LEFT JOIN subscriptions s ON s.plan_key = p.key AND s.organization_id = $1
     WHERE s.organization_id IS NOT NULL OR p.key = 'free'
     ORDER BY (s.organization_id IS NULL), p.position LIMIT 1`,
    [organizationId],
  );
  const row = rows[0];
  if (row === undefined) throw new Error("The Free plan is missing.");
  const subscription =
    row.status === null || row.period_start === null || row.period_end === null
      ? null
      : { status: row.status, period_start: row.period_start, period_end: row.period_end };
  return { plan: toPlan(row), confirmed: row.figures_confirmed, subscription };
}

/** `GET /v1/billing`. Null when the Organization is gone. */
export async function billingOf(q: Queryable, organizationId: string, now: Date): Promise<BillingResponse | null> {
  const month = usageMonthOf(now);
  const usage = await usageOfMonth(q, organizationId, month, now);
  if (usage === null) return null;
  const { plan, confirmed, subscription } = await planOf(q, organizationId);
  const plans = await listPlans(q);
  return {
    month,
    plan,
    subscription,
    figures_confirmed: confirmed,
    plans: plans.map((entry) => entry.plan),
    usage: {
      requests: { used: usage.totals.requests, included: plan.included.requests },
      apps: { used: usage.apps_count, included: plan.included.apps },
      guard_devices: {
        used: usage.totals.guard_devices,
        included: plan.included.guard_devices,
        capped: usage.totals.guard_devices_capped,
      },
      sandbox_minutes: { used: usage.totals.sandbox_minutes, included: plan.included.sandbox_minutes },
    },
  };
}

/**
 * Whether one more App may be made. Refused only when the plan's figures are confirmed and the Organization has
 * as many Apps as the plan includes: placeholders gate nobody.
 */
export async function mayAddApp(q: Queryable, organizationId: string): Promise<boolean> {
  const { plan, confirmed } = await planOf(q, organizationId);
  if (!confirmed) return true;
  // One creation at a time per Organization, so two requests cannot both take the last place.
  await q.query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE", [organizationId]);
  const { rows } = await q.query<{ n: string }>("SELECT count(*)::text AS n FROM apps WHERE organization_id = $1", [
    organizationId,
  ]);
  return Number(rows[0]?.n ?? 0) < plan.included.apps;
}
