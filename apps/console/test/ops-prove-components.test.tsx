import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ORG_ID, operatorState } from "./helpers/campaigns.ts";
import { OPS_TOKEN, sloReport } from "./helpers/slo.ts";

// Slice 15a: the operator's Campaign switches on /ops — the state (enabled, killed, suspended Organizations, active
// count) and the controls Kill, Enable, Suspend and Resume, each with a required reason — rendered with the API client,
// the operator session and the Server Actions replaced.

vi.mock("@/app/ops/actions.ts", () => ({
  opsSignInAction: vi.fn(),
  opsSignOutAction: vi.fn(),
  proveSwitchAction: vi.fn(),
}));
vi.mock("@/app/actions.ts", () => ({ signOutAction: vi.fn() }));
const opsSession = vi.hoisted(() => ({ token: undefined as string | undefined }));
vi.mock("@/lib/ops-session.ts", () => ({ readOpsSession: vi.fn(async () => opsSession.token) }));
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  getSloReport: vi.fn(),
  getProveOperatorState: vi.fn(),
}));
vi.mock("next/navigation", async (original) => ({
  ...(await original<typeof import("next/navigation")>()),
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import * as actions from "@/app/ops/actions.ts";
import OpsPage from "@/app/ops/page.tsx";
import { ProveSwitch } from "@/features/ops/prove-switch.tsx";
import * as api from "@/lib/api.ts";

const fieldsOf = (data: FormData): Record<string, string> =>
  Object.fromEntries([...data.entries()].map(([k, v]) => [k, String(v)]));
const sent = (): Record<string, string> => {
  const data = vi.mocked(actions.proveSwitchAction).mock.calls.at(-1)?.[1];
  if (!data) throw new Error("the action was not called");
  return fieldsOf(data);
};
const open = async (query: Record<string, string | string[] | undefined> = {}) =>
  render(await OpsPage({ searchParams: Promise.resolve(query) }));

beforeEach(() => {
  vi.mocked(actions.proveSwitchAction).mockReset();
  vi.mocked(actions.proveSwitchAction).mockResolvedValue(null);
  vi.mocked(api.getSloReport).mockReset();
  vi.mocked(api.getSloReport).mockResolvedValue(sloReport());
  vi.mocked(api.getProveOperatorState).mockReset();
  opsSession.token = OPS_TOKEN;
});

describe("ProveSwitch", () => {
  describe("slice 15b, step C: model spending", () => {
    const spend = {
      lifetime_micro_usd: 41_000_000,
      lifetime_cap_micro_usd: 50_000_000,
      month: "2026-12",
      month_micro_usd: 36_000_001,
      unsettled_micro_usd: 170_000,
      month_cap_micro_usd: 45_000_000,
      campaign_cap_micro_usd: 3_000_000,
      price_as_of: "2026-11-03",
      alert_level: 80 as const,
      model_disabled: false,
      model_disabled_at: null,
      organizations: [{ organization_id: ORG_ID, micro_usd: 36_000_001 }],
    };
    const engine = { selected: true, on: true, reason: null, model: "claude-opus-5-5" };

    it("shows the engine, the month against its cap to the cent, what is reserved, the cap of a Campaign and the price date", () => {
      render(<ProveSwitch state={operatorState({ model_engine: engine, model_spend: spend })} />);
      expect(screen.getByTestId("prove-model-engine").textContent).toBe("On: claude-opus-5-5");
      expect(screen.getByTestId("prove-model-month").textContent).toBe("36.01 USD of 45.00 USD in 2026-12 (UTC)");
      expect(screen.getByTestId("prove-model-alert").textContent).toBe(
        "80 per cent of the cap for the month was reached.",
      );
      expect(screen.getByTestId("prove-model-unsettled").textContent).toBe("0.17 USD");
      expect(screen.getByTestId("prove-model-lifetime").textContent).toBe(
        "41.00 USD of 50.00 USD since this service first ran",
      );
      expect(screen.getByTestId("prove-model-campaign-cap").textContent).toBe("3.00 USD");
      expect(screen.getByTestId("prove-model-price").textContent).toBe("2026-11-03");
      expect(screen.getByTestId("prove-model-organizations").textContent).toContain(`${ORG_ID}36.01 USD`);
      // The switch, with a reason.
      const form = screen.getByTestId("prove-model-form");
      expect(within(form).getByRole("button").textContent).toBe("Turn model spending off");
      expect(within(form).getByLabelText(/Reason/)).toBeTruthy();
    });

    it("says why the engine is off, in words, for every reason the API can give — and an unknown one as it is", () => {
      const reasons: [string, string][] = [
        ["campaigns_disabled", "Off: Campaigns are off on this API."],
        ["model_missing", "Off: no model is configured."],
        ["price_missing", "Off: the price table has no entry for the configured model."],
        ["price_stale", "Off: the price of the configured model is older than 90 days."],
        ["spend_cap_unset", "Off: a spending cap is not set."],
        ["spend_cap_order", "Off: the cap of a Campaign is above the cap for the month."],
        ["key_missing", "Off: no key for the model provider is configured."],
        ["evaluation_only", "Off: this version runs the model only in its evaluation."],
        ["network_denial_unproven", "Off: the sandbox of engine children is not proven."],
        ["broker_not_started", "Off: the process that calls the model did not start."],
        ["broker_exited", "Off: the process that calls the model stopped. Restart the API."],
        ["model_disabled", "Off: the operator turned model spending off."],
        [
          "spend_anomaly",
          "Off: a usage report broke the spending rules. Check the ledger, clear the anomaly, then restart the API.",
        ],
        [
          "broker_ceiling",
          "Off: the process that calls the model reached its own ceiling. Check the ledger, then restart the API.",
        ],
        ["some_new_reason", "Off: some_new_reason"],
      ];
      for (const [reason, text] of reasons) {
        const { unmount } = render(
          <ProveSwitch state={operatorState({ model_engine: { ...engine, on: false, reason }, model_spend: spend })} />,
        );
        expect(screen.getByTestId("prove-model-engine").textContent, reason).toBe(text);
        unmount();
      }
    });

    it("with the switch set: says since when, and offers to turn spending on again; without a price or a cap, says so", () => {
      const { unmount } = render(
        <ProveSwitch
          state={operatorState({
            model_engine: { ...engine, on: false, reason: "model_disabled" },
            model_spend: {
              ...spend,
              alert_level: 0,
              organizations: [],
              price_as_of: null,
              month_cap_micro_usd: 0,
              month_micro_usd: 0,
              model_disabled: true,
              model_disabled_at: "2026-12-02T08:00:00.000Z",
            },
          })}
        />,
      );
      expect(screen.getByTestId("prove-model-switch").textContent).toMatch(/^Off since 2026-12-02 08:00/);
      expect(within(screen.getByTestId("prove-model-form")).getByRole("button").textContent).toBe(
        "Turn model spending on",
      );
      expect(screen.getByTestId("prove-model-price").textContent).toBe("No price for the configured model");
      expect(screen.getByTestId("prove-model-month").textContent).toBe("0.00 USD of 0.00 USD in 2026-12 (UTC)");
      expect(screen.queryByTestId("prove-model-alert")).toBeNull();
      expect(screen.getByTestId("prove-model-organizations").textContent).toBe("None this month");
      unmount();
      // A service that did not select the model engine, or an older API: nothing of this is shown.
      render(<ProveSwitch state={operatorState()} />);
      expect(screen.queryByTestId("prove-model")).toBeNull();
      expect(screen.queryByTestId("prove-model-form")).toBeNull();
    });

    it("second review: lists the history of the model switches — each trip, clearing, disabling and enabling with its reason — as text", () => {
      const events = [
        { at: "2026-12-02T09:00:00.000Z", kind: "clear" as const, reason: "ledger checked" },
        { at: "2026-12-02T08:00:00.000Z", kind: "trip" as const, reason: "spend anomaly (answer) in Campaign cmp_x" },
        { at: "2026-12-01T08:00:00.000Z", kind: "enable" as const, reason: "review done" },
        { at: "2026-12-01T07:00:00.000Z", kind: "disable" as const, reason: "<b>cost</b> review" },
      ];
      const { unmount } = render(
        <ProveSwitch state={operatorState({ model_engine: engine, model_spend: { ...spend, events } })} />,
      );
      const rows = within(screen.getByTestId("prove-model-events")).getAllByRole("listitem");
      expect(rows.map((row) => row.textContent)).toEqual([
        expect.stringMatching(/^2026-12-02 09:00.* UTC: Anomaly cleared\. ledger checked$/),
        expect.stringMatching(/UTC: Spend anomaly\. spend anomaly \(answer\) in Campaign cmp_x$/),
        expect.stringMatching(/UTC: Model spending turned on\. review done$/),
        expect.stringMatching(/UTC: Model spending turned off\. <b>cost<\/b> review$/),
      ]);
      expect(screen.getByTestId("prove-model-events").querySelector("b")).toBeNull();
      unmount();
      // None yet, and an API that does not send the history.
      const none = render(
        <ProveSwitch state={operatorState({ model_engine: engine, model_spend: { ...spend, events: [] } })} />,
      );
      expect(screen.getByTestId("prove-model-events").textContent).toBe("None");
      none.unmount();
      render(<ProveSwitch state={operatorState({ model_engine: engine, model_spend: spend })} />);
      expect(screen.queryByTestId("prove-model-events")).toBeNull();
    });

    it("says once what the model switch did", () => {
      const { rerender } = render(
        <ProveSwitch state={operatorState()} done={{ change: "model-disable", stopped: 1 }} />,
      );
      expect(screen.getByTestId("prove-done").textContent).toBe("Model spending is off. 1 model Campaigns were ended.");
      rerender(<ProveSwitch state={operatorState()} done={{ change: "model-enable" }} />);
      expect(screen.getByTestId("prove-done").textContent).toBe("Model spending is on again.");
    });
  });

  it("step B review: says which of the three the sandbox of engine children is on this host", () => {
    const cases = [
      [
        { state: "proven", sandboxed: true, reason: null },
        "Proven: engine children run inside the sandbox of the operating system.",
      ],
      [
        { state: "wrapper_unproven", sandboxed: false, reason: "no_answer" },
        "Not proven (no_answer): the scripted engine still runs inside the sandbox, which the test at the start could not prove. The model engine stays off.",
      ],
      [
        { state: "no_wrapper", sandboxed: false, reason: "no_wrapper" },
        "None on this host: the scripted engine runs without a sandbox of the operating system, with network access limited only by Node. The model engine stays off.",
      ],
      [{ state: "not_tested", sandboxed: false, reason: "not_tested" }, "Not tested: Campaigns are off."],
    ] as const;
    for (const [engine_children, text] of cases) {
      const { unmount } = render(<ProveSwitch state={operatorState({ engine_children })} />);
      const fact = screen.getByTestId("prove-sandbox");
      expect(fact.textContent).toBe(text);
      expect(fact.getAttribute("data-state")).toBe(engine_children.state);
      unmount();
    }
    // An API older than this field says nothing, and neither does the page.
    render(<ProveSwitch state={operatorState()} />);
    expect(screen.queryByTestId("prove-sandbox")).toBeNull();
  });

  it("shows the state: on, not killed, nothing suspended, the active count", () => {
    render(<ProveSwitch state={operatorState({ active: 2 })} />);
    expect(screen.getByTestId("prove-enabled").textContent).toBe("On");
    expect(screen.getByTestId("prove-killed").textContent).toBe("Not engaged");
    expect(screen.getByTestId("prove-killed").getAttribute("data-killed")).toBe("false");
    expect(screen.getByTestId("prove-active").textContent).toBe("2");
    expect(screen.getByTestId("prove-suspended").textContent).toBe("None");
  });

  it("shows a service with Campaigns off, an engaged kill switch and the suspended Organizations", () => {
    render(
      <ProveSwitch
        state={operatorState({
          enabled: false,
          killed: true,
          killed_at: "2026-11-16T10:00:00.000Z",
          suspended: [{ organization_id: ORG_ID, suspended_at: "2026-11-15T08:00:00.000Z" }],
        })}
      />,
    );
    expect(screen.getByTestId("prove-enabled").textContent).toBe(
      "Off: no Campaign can be created or started on this API.",
    );
    const killed = screen.getByTestId("prove-killed");
    expect(killed.textContent).toBe("Engaged since 2026-11-16 10:00:00 UTC");
    expect(killed.getAttribute("data-killed")).toBe("true");
    expect(killed.querySelector("svg")).not.toBeNull();
    const suspended = screen.getAllByTestId("prove-suspended-organization");
    expect(suspended).toHaveLength(1);
    expect(suspended[0]?.textContent).toContain(ORG_ID);
    expect(suspended[0]?.textContent).toContain("since 2026-11-15 08:00:00 UTC");
  });

  it("offers Kill with a required reason while not killed, and Enable instead once killed", async () => {
    const { unmount } = render(<ProveSwitch state={operatorState()} />);
    const kill = screen.getByTestId("prove-global-form");
    expect(within(kill).queryByRole("button", { name: "Enable Campaigns" })).toBeNull();
    const reason = within(kill).getByLabelText("Reason") as HTMLInputElement;
    expect(reason.required).toBe(true);
    expect(reason.maxLength).toBe(500);
    fireEvent.change(reason, { target: { value: "Incident 42" } });
    const button = within(kill).getByRole("button", { name: "Stop all Campaigns" }) as HTMLButtonElement;
    expect(button.type).toBe("submit");
    expect(button.name).toBe("change");
    expect(button.value).toBe("kill");
    await act(async () => {
      fireEvent.click(button);
    });
    expect(sent()).toEqual({ reason: "Incident 42", change: "kill" });
    unmount();

    render(<ProveSwitch state={operatorState({ killed: true, killed_at: "2026-11-16T10:00:00.000Z" })} />);
    const enable = screen.getByTestId("prove-global-form");
    expect(within(enable).queryByRole("button", { name: "Stop all Campaigns" })).toBeNull();
    fireEvent.change(within(enable).getByLabelText("Reason"), { target: { value: "Closed" } });
    await act(async () => {
      fireEvent.click(within(enable).getByRole("button", { name: "Enable Campaigns" }));
    });
    expect(sent()).toEqual({ reason: "Closed", change: "enable" });
  });

  it("suspends and resumes one Organization by id, each with a required reason", async () => {
    render(<ProveSwitch state={operatorState()} />);
    const form = screen.getByTestId("prove-organization-form");
    const id = within(form).getByLabelText("Organization id") as HTMLInputElement;
    expect(id.required).toBe(true);
    expect(id.pattern).toBe("org_[0-9a-f]{24}");
    const reason = within(form).getByLabelText("Reason") as HTMLInputElement;
    expect(reason.required).toBe(true);
    fireEvent.change(id, { target: { value: ORG_ID } });
    fireEvent.change(reason, { target: { value: "Abuse report" } });
    await act(async () => {
      fireEvent.click(within(form).getByRole("button", { name: "Suspend" }));
    });
    expect(sent()).toEqual({ organization: ORG_ID, reason: "Abuse report", change: "suspend" });
    fireEvent.change(within(form).getByLabelText("Organization id"), { target: { value: ORG_ID } });
    fireEvent.change(within(form).getByLabelText("Reason"), { target: { value: "Cleared" } });
    await act(async () => {
      fireEvent.click(within(form).getByRole("button", { name: "Resume" }));
    });
    expect(sent()).toEqual({ organization: ORG_ID, reason: "Cleared", change: "resume" });
  });

  it("shows a refusal at its field and keeps what was typed", async () => {
    vi.mocked(actions.proveSwitchAction).mockResolvedValue({
      ok: false,
      errors: [{ path: "organization", message: "Nothing was changed. There is no such Organization." }],
      values: { change: "suspend", organization: ORG_ID, reason: "Abuse report" },
    });
    render(<ProveSwitch state={operatorState()} />);
    const form = screen.getByTestId("prove-organization-form");
    fireEvent.change(within(form).getByLabelText("Organization id"), { target: { value: ORG_ID } });
    fireEvent.change(within(form).getByLabelText("Reason"), { target: { value: "Abuse report" } });
    await act(async () => {
      fireEvent.click(within(form).getByRole("button", { name: "Suspend" }));
    });
    const id = within(form).getByLabelText("Organization id") as HTMLInputElement;
    expect(id.getAttribute("aria-invalid")).toBe("true");
    expect(id.value).toBe(ORG_ID);
    expect((within(form).getByLabelText("Reason") as HTMLInputElement).value).toBe("Abuse report");
    expect(form.textContent).toContain("There is no such Organization.");
    // The other form is untouched.
    expect(screen.getByTestId("prove-global-form").textContent).not.toContain("no such Organization");
  });

  it("says what the last change did", () => {
    const { rerender } = render(
      <ProveSwitch state={operatorState({ killed: true })} done={{ change: "kill", stopped: 2 }} />,
    );
    expect(screen.getByTestId("prove-done").textContent).toBe("All Campaigns are stopped. 2 were ended.");
    expect(screen.getByTestId("prove-done").getAttribute("role")).toBe("status");
    rerender(<ProveSwitch state={operatorState()} done={{ change: "enable" }} />);
    expect(screen.getByTestId("prove-done").textContent).toBe("Campaigns are enabled again.");
    rerender(<ProveSwitch state={operatorState()} done={{ change: "suspend", stopped: 0 }} />);
    expect(screen.getByTestId("prove-done").textContent).toBe(
      "The Organization is suspended. 0 of its Campaigns were ended.",
    );
    rerender(<ProveSwitch state={operatorState()} done={{ change: "resume" }} />);
    expect(screen.getByTestId("prove-done").textContent).toBe("The suspension is lifted.");
  });
});

describe("/ops with the Campaign switches", () => {
  it("shows the switches read with the operator token, above the SLO panels", async () => {
    vi.mocked(api.getProveOperatorState).mockResolvedValue(operatorState({ active: 1 }));
    await open();
    expect(api.getProveOperatorState).toHaveBeenCalledWith(OPS_TOKEN);
    const section = screen.getByTestId("ops-prove");
    expect(within(section).getByRole("heading", { name: "Pentest Campaigns" })).toBeTruthy();
    expect(within(section).getByTestId("prove-active").textContent).toBe("1");
    expect(screen.getAllByTestId("slo-panel").length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain(OPS_TOKEN);
  });

  it("says what a change did from the address, and ignores values it does not know", async () => {
    vi.mocked(api.getProveOperatorState).mockResolvedValue(operatorState({ killed: true }));
    const first = await open({ prove: "kill", stopped: "3" });
    expect(screen.getByTestId("prove-done").textContent).toBe("All Campaigns are stopped. 3 were ended.");
    first.unmount();
    const second = await open({ prove: "launch", stopped: "3" });
    expect(screen.queryByTestId("prove-done")).toBeNull();
    second.unmount();
    await open({ prove: "kill", stopped: "<b>" });
    expect(screen.getByTestId("prove-done").textContent).toBe("All Campaigns are stopped. 0 were ended.");
  });

  it("keeps the SLO report when the switches are not available or cannot be read, and says which", async () => {
    vi.mocked(api.getProveOperatorState).mockRejectedValueOnce(new api.NotFoundError("404"));
    const first = await open();
    expect(screen.getByTestId("ops-prove-disabled").textContent).toBe(
      "The operator switches of Campaigns are not available on this API.",
    );
    expect(screen.queryByTestId("prove-global-form")).toBeNull();
    expect(screen.getAllByTestId("slo-panel").length).toBeGreaterThan(0);
    first.unmount();
    vi.mocked(api.getProveOperatorState).mockRejectedValueOnce(new api.ApiError("down", 0));
    await open();
    expect(screen.getByTestId("ops-prove-unavailable").textContent).toBe(
      "The state of Campaigns could not be read. Use Refresh to try again.",
    );
  });

  it("clears a token the API no longer accepts, and needs the operator session", async () => {
    vi.mocked(api.getProveOperatorState).mockRejectedValueOnce(new api.UnauthorizedError("401"));
    await expect(OpsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow("REDIRECT /ops/expired");
    opsSession.token = undefined;
    await expect(OpsPage({ searchParams: Promise.resolve({}) })).rejects.toThrow("REDIRECT /ops/sign-in");
  });
});
