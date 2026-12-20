import type { BillingResponse } from "@antireverse/protocol";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BillingReport } from "@/features/billing/billing-report.tsx";

// Slice 29a: Settings → Billing — the plan (Free without a subscription), whether the figures are final, each meter
// against what the plan includes (and the excess in words, not colour alone), and the plans on offer.
vi.mock("@/app/actions.ts", () => ({ signOutAction: vi.fn() }));

const FREE = {
  key: "free",
  name: "Free",
  price_idr: 0,
  included: { requests: 100_000, apps: 1, guard_devices: 500, sandbox_minutes: 30 },
  overage_idr: { per_1000_requests: 0, per_sandbox_minute: 0 },
};
const TEAM = {
  key: "team",
  name: "Team",
  price_idr: 500_000,
  included: { requests: 5_000_000, apps: 5, guard_devices: 25_000, sandbox_minutes: 600 },
  overage_idr: { per_1000_requests: 150, per_sandbox_minute: 2_000 },
};

function billing(overrides: Partial<BillingResponse> = {}): BillingResponse {
  return {
    month: "2026-12",
    plan: FREE,
    subscription: null,
    figures_confirmed: false,
    plans: [FREE, TEAM],
    usage: {
      requests: { used: 1_234, included: 100_000 },
      apps: { used: 1, included: 1 },
      guard_devices: { used: 12, included: 500, capped: false },
      sandbox_minutes: { used: 4.5, included: 30 },
    },
    ...overrides,
  };
}

describe("BillingReport", () => {
  it("says Free with no subscription, and that the figures are placeholders", () => {
    render(<BillingReport billing={billing()} />);
    expect(screen.getByTestId("billing-current").textContent).toContain("Free: no subscription yet.");
    expect(screen.getByTestId("billing-figures").textContent).toMatch(/placeholders/);
    expect(within(screen.getByTestId("billing-requests")).getByText(/of 100,000 included/)).toBeTruthy();
  });

  it("names the subscription's status and period, and marks the current plan", () => {
    render(
      <BillingReport
        billing={billing({
          plan: TEAM,
          figures_confirmed: true,
          subscription: { status: "grace", period_start: "2026-12-01", period_end: "2027-01-01" },
        })}
      />,
    );
    expect(screen.getByTestId("billing-current").textContent).toContain("Team: payment overdue, grace period");
    expect(screen.getByTestId("billing-current").textContent).toContain("2026-12-01 to 2027-01-01");
    expect(screen.getByTestId("billing-figures").textContent).toMatch(/final/);
    const cards = screen.getAllByTestId("billing-plan");
    expect(cards.map((card) => card.getAttribute("aria-current"))).toEqual([null, "true"]);
    expect(cards[1]?.textContent).toContain("Rp 500,000 per month");
    expect(cards[1]?.textContent).toContain("Rp 150 per 1,000 requests");
    expect(cards[0]?.textContent).toContain("Free");
  });

  it("says how far over the plan a meter is, in words", () => {
    render(
      <BillingReport
        billing={billing({
          usage: {
            requests: { used: 150_000, included: 100_000 },
            apps: { used: 1, included: 1 },
            guard_devices: { used: 12, included: 500, capped: false },
            sandbox_minutes: { used: 4.5, included: 30 },
          },
        })}
      />,
    );
    expect(screen.getByTestId("billing-requests").textContent).toContain("50,000 over");
    expect(screen.getByTestId("billing-apps").textContent).not.toContain("over");
  });

  it("shows capped Guard devices as a lower bound", () => {
    render(
      <BillingReport
        billing={billing({
          usage: {
            requests: { used: 0, included: 100_000 },
            apps: { used: 0, included: 1 },
            guard_devices: { used: 50_000, included: 500, capped: true },
            sandbox_minutes: { used: 0, included: 30 },
          },
        })}
      />,
    );
    expect(screen.getByTestId("billing-devices").textContent).toContain("at least 50,000");
  });
});
