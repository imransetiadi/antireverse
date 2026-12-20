import { BillingResponseSchema } from "@antireverse/protocol";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { bearer, createAppFor, createOrganization, expectProblem, makeTestApi, type TestApi } from "./helpers.ts";

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

// Slice 29a: plans, per-Organization subscriptions and limits. `GET /v1/billing` (admin key): the plan (Free until a
// subscription says otherwise), this month's usage against the plan's included amounts, and whether the figures are
// confirmed by the owner. The App limit refuses `POST /v1/apps` only where the plan's figures are confirmed: figures
// that are placeholders gate nobody.

describe("plans, subscriptions and limits (slice 29a)", () => {
  let api: TestApi;
  let admin = "";
  let organizationId = "";

  beforeAll(async () => {
    api = await makeTestApi();
    const created = await createOrganization(api, "Acme");
    admin = created.admin_key.key;
    organizationId = created.organization.id;
  });
  afterAll(async () => {
    await api.close();
  });

  const billing = async (key = admin) => {
    const res = await api.app.request("/v1/billing", { headers: bearer(key) });
    expect(res.status, await res.clone().text()).toBe(200);
    return BillingResponseSchema.parse(await res.json());
  };

  it("says Free, with usage against the included amounts, before any subscription exists", async () => {
    const body = await billing();
    expect(body.plan.key).toBe("free");
    expect(body.subscription).toBeNull();
    expect(body.figures_confirmed).toBe(false);
    expect(body.usage.apps).toEqual({ used: 0, included: body.plan.included.apps });
    expect(body.usage.requests.included).toBe(body.plan.included.requests);
    expect(body.plans.map((plan) => plan.key)).toEqual(["free", "team", "business"]);
  });

  it("counts the Organization's Apps against the plan", async () => {
    await createAppFor(api, admin, { name: "One" });
    expect((await billing()).usage.apps.used).toBe(1);
  });

  it("needs an admin key and shows only the caller's Organization", async () => {
    expect((await api.app.request("/v1/billing")).status).toBe(401);
    const other = await createOrganization(api, "Bravo");
    expect((await billing(other.admin_key.key)).usage.apps.used).toBe(0);
  });

  it("uses the subscription's plan when there is one", async () => {
    await api.db.owner((q) =>
      q.query(
        "INSERT INTO subscriptions (organization_id, plan_key, status, period_start, period_end) VALUES ($1, 'team', 'active', '2026-12-01', '2027-01-01')",
        [organizationId],
      ),
    );
    const body = await billing();
    expect(body.plan.key).toBe("team");
    expect(body.subscription).toMatchObject({ status: "active", period_start: "2026-12-01", period_end: "2027-01-01" });
  });

  it("refuses a new App over the plan's limit only when the plan's figures are confirmed", async () => {
    const created = await createOrganization(api, "Charlie");
    const key = created.admin_key.key;
    await createAppFor(api, key, { name: "A" });
    await createAppFor(api, key, { name: "B" });
    // Placeholder figures: nothing is refused, however many Apps there are.
    await createAppFor(api, key, { name: "C" });
    await api.db.owner((q) =>
      q.query("UPDATE plans SET figures_confirmed = true, included_apps = 3 WHERE key = 'free'"),
    );
    try {
      const refused = await api.app.request("/v1/apps", {
        method: "POST",
        headers: { ...bearer(key), "content-type": "application/json" },
        body: JSON.stringify({ name: "D", environment: "production" }),
      });
      const problem = await expectProblem(refused, 402);
      expect(problem.type).toMatch(/plan-limit$/);
    } finally {
      await api.db.owner((q) =>
        q.query("UPDATE plans SET figures_confirmed = false, included_apps = 1 WHERE key = 'free'"),
      );
    }
  });
});
