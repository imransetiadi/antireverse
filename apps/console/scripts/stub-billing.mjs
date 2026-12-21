// Billing of the stand-in API (slice 29a): `GET /v1/billing`, in the shape of the protocol (checked by
// test/stub-billing.test.ts). Every Organization is on the Free plan with no subscription; the figures are the
// placeholders of migration 0067 and stay unconfirmed. Usage is this month's, from the usage stand-in. As in the API,
// one read is taken from the budget that audit verification and the exports share (429 too-many-requests).
import { usageMonthOf } from "@antireverse/protocol";

const PROBLEMS = "https://antireverse.dev/problems/";

const plan = (key, name, price_idr, requests, apps, guard_devices, sandbox_minutes, perThousand, perMinute) => ({
  key,
  name,
  price_idr,
  included: { requests, apps, guard_devices, sandbox_minutes },
  overage_idr: { per_1000_requests: perThousand, per_sandbox_minute: perMinute },
});

export const STUB_PLANS = [
  plan("free", "Free", 0, 100000, 1, 500, 30, 0, 0),
  plan("team", "Team", 500000, 5000000, 5, 25000, 600, 150, 2000),
  plan("business", "Business", 2500000, 50000000, 25, 250000, 3000, 100, 1500),
];

/**
 * @param {{
 *   now?: () => number,
 *   usage: { usageOf: (organizationId: string, month: string, at: Date) => any },
 *   appCount: (organizationId: string) => number,
 *   takeRead: (organizationId: string) => { allowed: boolean, retryAfterS: number },
 * }} deps
 */
export function createBillingStore({ now = () => Date.now(), usage, appCount, takeRead }) {
  return {
    /** `GET /v1/billing`; null for any other request. */
    handle(organizationId, method, path) {
      if (path !== "/v1/billing" || method !== "GET") return null;
      const taken = takeRead(organizationId);
      if (!taken.allowed) {
        return {
          status: 429,
          body: {
            type: `${PROBLEMS}too-many-requests`,
            title: "Too many requests",
            status: 429,
            detail: "Too many reads for this Organization. Try again after the time in Retry-After.",
          },
          headers: { "retry-after": String(taken.retryAfterS) },
        };
      }
      const at = new Date(now());
      const month = usageMonthOf(at);
      const totals = usage.usageOf(organizationId, month, at).totals;
      const free = STUB_PLANS[0];
      return {
        status: 200,
        body: {
          month,
          plan: free,
          subscription: null,
          figures_confirmed: false,
          plans: STUB_PLANS,
          usage: {
            requests: { used: totals.requests, included: free.included.requests },
            apps: { used: appCount(organizationId), included: free.included.apps },
            guard_devices: {
              used: totals.guard_devices,
              included: free.included.guard_devices,
              capped: totals.guard_devices_capped,
            },
            sandbox_minutes: { used: totals.sandbox_minutes, included: free.included.sandbox_minutes },
          },
        },
      };
    },
  };
}
