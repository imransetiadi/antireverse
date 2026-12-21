// @vitest-environment node
import { BillingResponseSchema, ProblemSchema } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { createBillingStore } from "../scripts/stub-billing.mjs";
import { createUsageStore } from "../scripts/stub-usage.mjs";

// Slice 29a: the stand-in API answers `GET /v1/billing` in the shape of the protocol, so that Settings → Billing can be
// looked at against it.

const ORG = "org_0123456789abcdef01234567";
const T0 = Date.parse("2026-11-14T09:00:00.000Z");
const APPS = [{ id: "app_0123456789abcdef01234567", name: "Storefront", created_at: "2026-11-01T00:00:00.000Z" }];

function store(allowed = true) {
  const usage = createUsageStore({
    now: () => T0,
    apps: () => APPS,
    eventRetentionDays: () => 90,
    takeRead: () => ({ allowed: true, retryAfterS: 0 }),
  });
  return createBillingStore({
    now: () => T0,
    usage,
    appCount: () => APPS.length,
    takeRead: () => (allowed ? { allowed, retryAfterS: 0 } : { allowed, retryAfterS: 9 }),
  });
}

describe("stub billing", () => {
  it("answers the Free plan with this month's usage, unconfirmed figures and no subscription", () => {
    const answer = store().handle(ORG, "GET", "/v1/billing");
    expect(answer?.status).toBe(200);
    const body = BillingResponseSchema.parse(answer?.body);
    expect(body).toMatchObject({ month: "2026-11", subscription: null, figures_confirmed: false });
    expect(body.plan.key).toBe("free");
    expect(body.plans.map((plan) => plan.key)).toEqual(["free", "team", "business"]);
    expect(body.usage.apps).toEqual({ used: 1, included: 1 });
    expect(body.usage.requests.used).toBeGreaterThan(0);
  });

  it("refuses with 429 and Retry-After when the read budget is spent; ignores other requests", () => {
    const answer = store(false).handle(ORG, "GET", "/v1/billing");
    expect(answer?.status).toBe(429);
    expect(ProblemSchema.parse(answer?.body).status).toBe(429);
    expect(answer?.headers).toEqual({ "retry-after": "9" });
    expect(store().handle(ORG, "POST", "/v1/billing")).toBeNull();
    expect(store().handle(ORG, "GET", "/v1/usage")).toBeNull();
  });
});
