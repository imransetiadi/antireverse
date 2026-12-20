// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";

// Plans and billing (slice 29a). A plan's figures are IDR (whole rupiah) and the included amounts of what 17a meters:
// protected requests, Apps, monthly active Guard devices and Prove sandbox minutes. `figures_confirmed` is false while
// the figures are placeholders; the API then refuses nothing because of them.

const count = () => z.int().min(0);

export const PlanSchema = z.object({
  key: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/),
  name: z.string().min(1).max(64),
  price_idr: count(),
  included: z.object({
    requests: count(),
    apps: count(),
    guard_devices: count(),
    sandbox_minutes: count(),
  }),
  overage_idr: z.object({ per_1000_requests: count(), per_sandbox_minute: count() }),
});
export type Plan = z.infer<typeof PlanSchema>;

export const SubscriptionSchema = z.object({
  status: z.enum(["active", "grace"]),
  period_start: z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/),
  period_end: z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/),
});
export type Subscription = z.infer<typeof SubscriptionSchema>;

const used = () => z.object({ used: count(), included: count() });

/**
 * `GET /v1/billing`: the Organization's plan (Free without a subscription), the subscription, every plan on offer,
 * and this UTC month's usage against the plan's included amounts. `guard_devices_capped`: the count is a lower bound.
 */
export const BillingResponseSchema = z.object({
  month: z.string().regex(/^[0-9]{4}-(0[1-9]|1[0-2])$/),
  plan: PlanSchema,
  subscription: SubscriptionSchema.nullable(),
  figures_confirmed: z.boolean(),
  plans: z.array(PlanSchema),
  usage: z.object({
    requests: used(),
    apps: used(),
    guard_devices: used().extend({ capped: z.boolean() }),
    sandbox_minutes: z.object({ used: z.number().min(0), included: count() }),
  }),
});
export type BillingResponse = z.infer<typeof BillingResponseSchema>;
