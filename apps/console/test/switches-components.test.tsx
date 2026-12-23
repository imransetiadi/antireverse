import {
  type AppGuardSwitch,
  type AppSafeMode,
  EXAMPLE_APP_GUARD_SWITCH,
  EXAMPLE_APP_SAFE_MODE,
  EXAMPLE_GLOBAL_GUARD_SWITCH,
  EXAMPLE_GLOBAL_SAFE_MODE,
  EXAMPLE_OPS_AUDIT_ENTRY,
  EXAMPLE_POLICY,
  EXAMPLE_STORED_EVENT,
  type PolicyRule,
  type SwitchesResponse,
} from "@antireverse/protocol";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

// Slice 18i, step F: the kill switches in the Console — the banner on every page of an App while a switch holds, the
// top-bar state, the safe-mode switch with its confirmation on the Policy page, Rules served as Monitor, the Guard
// card, and on /ops the global switches and the operator chain. Server Actions are fakes: what a form sends is the
// contract.

vi.mock("@/app/actions.ts", () => ({
  setSafeModeAction: vi.fn(),
  setGuardSwitchAction: vi.fn(),
  setRuleModeAction: vi.fn(),
  removeRuleAction: vi.fn(),
  signOutAction: vi.fn(),
}));
vi.mock("@/app/ops/actions.ts", () => ({ opsSwitchAction: vi.fn() }));

import { AppShell } from "@/components/app-shell.tsx";
import { EventRow } from "@/features/live-feed/event-row.tsx";
import { GlobalSwitches } from "@/features/ops/global-switches.tsx";
import { OperatorChain } from "@/features/ops/operator-chain.tsx";
import { RuleList } from "@/features/policy/rule-list.tsx";
import { SwitchesBanner } from "@/features/switches/banner.tsx";
import { appSafeMode } from "@/features/switches/describe.ts";
import { GuardCard } from "@/features/switches/guard-card.tsx";
import { SafeModeSwitch } from "@/features/switches/safe-mode-switch.tsx";

afterEach(cleanup);

const APP = EXAMPLE_APP_SAFE_MODE.app_id;
const OTHER_APP = "app_fedcba9876543210fedcba98";
const NOW = Date.parse("2026-12-11T12:00:00.000Z"); // two days and two hours after EXAMPLE_APP_SAFE_MODE.since
const none: SwitchesResponse = { safe_mode: { global: null, app_environments: [] }, guard: { global: null, apps: [] } };
const withAppSafeMode = (entry: AppSafeMode = EXAMPLE_APP_SAFE_MODE): SwitchesResponse => ({
  ...none,
  safe_mode: { global: null, app_environments: [entry] },
});
const fieldsOf = (form: HTMLFormElement): Record<string, string> =>
  Object.fromEntries([...new FormData(form).entries()].map(([name, value]) => [name, String(value)]));

describe("appSafeMode", () => {
  it("says which switch holds an App Environment: its own, global, or both", () => {
    expect(appSafeMode(none, APP, "production")).toEqual({ scope: null, own: null, global: null });
    expect(appSafeMode(withAppSafeMode(), APP, "production").scope).toBe("app");
    expect(appSafeMode(withAppSafeMode(), APP, "staging").scope).toBeNull();
    expect(appSafeMode(withAppSafeMode(), OTHER_APP, "production").scope).toBeNull();
    const global = { ...none, safe_mode: { global: EXAMPLE_GLOBAL_SAFE_MODE, app_environments: [] } };
    expect(appSafeMode(global, APP, "staging").scope).toBe("global");
    const both = {
      ...withAppSafeMode(),
      safe_mode: { ...withAppSafeMode().safe_mode, global: EXAMPLE_GLOBAL_SAFE_MODE },
    };
    expect(appSafeMode(both, APP, "production").scope).toBe("both");
  });
});

describe("SwitchesBanner", () => {
  it("shows nothing while no switch holds", () => {
    render(<SwitchesBanner switches={none} appId={APP} now={NOW} />);
    expect(screen.queryByTestId("switches-banner")).toBeNull();
  });

  it("says what is suspended, by whom, since when, why, and that Containment blocks still block", () => {
    render(<SwitchesBanner switches={withAppSafeMode()} appId={APP} now={NOW} />);
    const item = screen.getByTestId("switches-banner-item");
    expect(item.dataset.kind).toBe("app-safe-mode");
    const text = item.textContent ?? "";
    expect(text).toContain("Safe mode in production");
    expect(text).toContain("every Rule and virtual patch only observes");
    expect(text).toContain(
      `admin key ${EXAMPLE_APP_SAFE_MODE.actor.kind === "admin_key" ? EXAMPLE_APP_SAFE_MODE.actor.key_id : ""}`,
    );
    expect(text).toContain("2026-12-09 10:00:00");
    expect(text).toContain("for 2 days");
    expect(text).toContain(EXAMPLE_APP_SAFE_MODE.reason);
    expect(text).toContain("Containment blocks still block");
    expect(
      within(item)
        .getByRole("link", { name: /Containment/ })
        .getAttribute("href"),
    ).toBe(`/apps/${APP}/containment`);
    expect(
      within(item)
        .getByRole("link", { name: /Policy/ })
        .getAttribute("href"),
    ).toBe(`/apps/${APP}/policy?environment=production`);
  });

  it("names another App's safe mode not at all, and the operator as the Airverse operator", () => {
    render(<SwitchesBanner switches={withAppSafeMode()} appId={OTHER_APP} now={NOW} />);
    expect(screen.queryByTestId("switches-banner")).toBeNull();
    cleanup();
    const global = { ...none, safe_mode: { global: EXAMPLE_GLOBAL_SAFE_MODE, app_environments: [] } };
    render(<SwitchesBanner switches={global} appId={OTHER_APP} now={NOW} />);
    const item = screen.getByTestId("switches-banner-item");
    expect(item.dataset.kind).toBe("global-safe-mode");
    expect(item.textContent).toContain("Airverse operator");
    expect(item.textContent).toContain("every App");
  });

  it("shows the Guard switch while it is not on, the stricter of the App's and the global level", () => {
    const guard: SwitchesResponse = {
      ...none,
      guard: { global: EXAMPLE_GLOBAL_GUARD_SWITCH, apps: [EXAMPLE_APP_GUARD_SWITCH] },
    };
    render(<SwitchesBanner switches={guard} appId={APP} now={NOW} />);
    const item = screen.getByTestId("switches-banner-item");
    expect(item.dataset.kind).toBe("guard");
    expect(item.dataset.level).toBe("off");
    expect(item.textContent).toContain("Guard is off");
    expect(item.textContent).toContain("signature Rules only observe");
  });

  it("without an App, counts the Apps whose own Guard is not on (review L5)", () => {
    render(
      <SwitchesBanner switches={{ ...none, guard: { global: null, apps: [EXAMPLE_APP_GUARD_SWITCH] } }} now={NOW} />,
    );
    const item = screen.getByTestId("switches-banner-item");
    expect(item.dataset.kind).toBe("guard");
    expect(item.textContent).toContain("Guard is not on for 1 App");
  });

  it("without an App, sums up the Organization", () => {
    const two = {
      ...none,
      safe_mode: {
        global: null,
        app_environments: [EXAMPLE_APP_SAFE_MODE, { ...EXAMPLE_APP_SAFE_MODE, app_id: OTHER_APP }],
      },
    };
    render(<SwitchesBanner switches={two} now={NOW} />);
    expect(screen.getByTestId("switches-banner-item").textContent).toContain("Safe mode holds for 2 App Environments");
  });
});

describe("AppShell", () => {
  const organization = { id: "org_0123456789abcdef01234567", name: "Acme", created_at: "2026-11-01T00:00:00.000Z" };
  it("shows the safe-mode state in the top bar and the banner above it", () => {
    render(
      <AppShell organization={organization} switches={{ state: withAppSafeMode(), appId: APP }}>
        <p>page</p>
      </AppShell>,
    );
    expect(screen.getByTestId("switches-state").textContent).toContain("Safe mode");
    expect(screen.getByTestId("switches-banner")).toBeTruthy();
  });

  it("shows neither while nothing holds", () => {
    render(
      <AppShell organization={organization} switches={{ state: none, appId: APP }}>
        <p>page</p>
      </AppShell>,
    );
    expect(screen.queryByTestId("switches-state")).toBeNull();
    expect(screen.queryByTestId("switches-banner")).toBeNull();
  });
});

describe("SafeModeSwitch", () => {
  const counts = { rules: 3, patches: 1, containments: 2 };

  it("asks to confirm with the App, the Environment, what will only observe and what still blocks", () => {
    render(
      <SafeModeSwitch
        appId={APP}
        appName="Shop"
        environment="production"
        state={appSafeMode(none, APP, "production")}
        counts={counts}
      />,
    );
    const confirm = screen.getByTestId("safe-mode-confirm");
    const text = confirm.textContent ?? "";
    expect(text).toContain("Shop");
    expect(text).toContain("production");
    expect(text).toContain("3 enforced Rules and 1 enforced virtual patch will only observe");
    expect(text).toContain("2 Containment blocks still block");
    const form = confirm.querySelector("form") as HTMLFormElement;
    expect(fieldsOf(form)).toMatchObject({ appId: APP, environment: "production", on: "true" });
    const typed = within(confirm).getByLabelText(/Type production to confirm/) as HTMLInputElement;
    expect(typed.required).toBe(true);
    expect(typed.dataset.askAgain).toBe("");
    const reason = within(confirm).getByLabelText(/Reason/) as HTMLInputElement;
    expect(reason.required).toBe(true);
  });

  it("never says Rules still block when a count could not be read (review M2)", () => {
    render(
      <SafeModeSwitch
        appId={APP}
        appName="Shop"
        environment="production"
        state={appSafeMode(none, APP, "production")}
        counts={{ rules: 2, patches: null, containments: null }}
      />,
    );
    const text = screen.getByTestId("safe-mode-confirm").textContent ?? "";
    expect(text).toContain("2 enforced Rules and the enforced virtual patches will only observe");
    expect(text).toContain("Containment blocks still block");
    expect(text).not.toMatch(/Rules[^;]*still block/);
  });

  it("offers the lift with a reason while the Organization holds it", () => {
    render(
      <SafeModeSwitch
        appId={APP}
        appName="Shop"
        environment="production"
        state={appSafeMode(withAppSafeMode(), APP, "production")}
        counts={counts}
      />,
    );
    const lift = screen.getByTestId("safe-mode-lift");
    expect(fieldsOf(lift as HTMLFormElement)).toMatchObject({ appId: APP, environment: "production", on: "false" });
    expect((within(lift).getByLabelText(/Reason/) as HTMLInputElement).required).toBe(true);
    expect(screen.queryByTestId("safe-mode-confirm")).toBeNull();
  });

  it("says only the operator can lift what the operator holds, and offers no form", () => {
    const held = withAppSafeMode({ ...EXAMPLE_APP_SAFE_MODE, actor: { kind: "operator" }, held_by: "operator" });
    render(
      <SafeModeSwitch
        appId={APP}
        appName="Shop"
        environment="production"
        state={appSafeMode(held, APP, "production")}
        counts={counts}
      />,
    );
    expect(screen.getByTestId("safe-mode-held").textContent).toContain("Only the Airverse operator can lift it");
    expect(screen.queryByTestId("safe-mode-lift")).toBeNull();
    cleanup();
    const global = { ...none, safe_mode: { global: EXAMPLE_GLOBAL_SAFE_MODE, app_environments: [] } };
    render(
      <SafeModeSwitch
        appId={APP}
        appName="Shop"
        environment="production"
        state={appSafeMode(global, APP, "production")}
        counts={counts}
      />,
    );
    expect(screen.getByTestId("safe-mode-held").textContent).toContain("Only the Airverse operator can lift it");
    // The Organization can still throw its own, which outlasts the global one.
    expect(screen.getByTestId("safe-mode-confirm")).toBeTruthy();
  });
});

describe("RuleList in safe mode", () => {
  const [enforced, monitored] = EXAMPLE_POLICY.rules as [PolicyRule, PolicyRule];
  it("keeps the stored mode and marks each enforced Rule as served as Monitor, dashed", () => {
    render(
      <RuleList
        appId={APP}
        appName="Shop"
        environment="production"
        version={3}
        rules={[enforced, monitored]}
        safeMode
      />,
    );
    const served = screen.getAllByTestId("rule-served-monitor");
    expect(served).toHaveLength(1);
    expect(served[0]?.textContent).toContain("Served as Monitor — safe mode");
    expect(served[0]?.className).toContain("border-dashed");
    expect(screen.getAllByTestId("mode-tag").map((tag) => tag.dataset.mode)).toEqual(["enforce", "monitor"]);
  });

  it("marks nothing outside safe mode", () => {
    render(<RuleList appId={APP} appName="Shop" environment="production" version={3} rules={[enforced, monitored]} />);
    expect(screen.queryAllByTestId("rule-served-monitor")).toHaveLength(0);
  });
});

describe("GuardCard", () => {
  it("shows Guard on, and the change with a level and a required reason", () => {
    render(<GuardCard appId={APP} own={null} global={null} />);
    expect(screen.getByTestId("guard-level").textContent).toContain("On");
    const form = screen.getByTestId("guard-form") as HTMLFormElement;
    expect(fieldsOf(form)).toMatchObject({ appId: APP });
    expect(
      within(form)
        .getAllByRole("radio")
        .map((radio) => (radio as HTMLInputElement).value),
    ).toEqual(["on", "integrity_off", "off"]);
    expect((within(form).getByLabelText(/Reason/) as HTMLInputElement).required).toBe(true);
  });

  it("shows the App's level, who set it, since when and why", () => {
    render(<GuardCard appId={APP} own={EXAMPLE_APP_GUARD_SWITCH} global={null} />);
    const level = screen.getByTestId("guard-level");
    expect(level.dataset.level).toBe("off");
    const card = screen.getByTestId("guard-card").textContent ?? "";
    expect(card).toContain("2026-12-09 12:00:00");
    expect(card).toContain(EXAMPLE_APP_GUARD_SWITCH.reason);
  });

  it("names the global level and the operator's hold", () => {
    const held: AppGuardSwitch = { ...EXAMPLE_APP_GUARD_SWITCH, actor: { kind: "operator" }, held_by: "operator" };
    render(<GuardCard appId={APP} own={held} global={EXAMPLE_GLOBAL_GUARD_SWITCH} />);
    expect(screen.getByTestId("guard-global").textContent).toContain("Integrity checks off for every App");
    expect(screen.getByTestId("guard-held").textContent).toContain("Only the Airverse operator can change it");
    expect(screen.queryByTestId("guard-form")).toBeNull();
  });
});

describe("/ops — global switches and the operator chain", () => {
  it("offers global safe mode with a typed confirmation and a reason, and shows pending fan-outs", () => {
    render(
      <GlobalSwitches
        safeMode={{ safe_mode: null, fanout_pending: 3, fanout_failures: 1 }}
        guard={{ guard: null, fanout_pending: 0, fanout_failures: 0 }}
      />,
    );
    const card = screen.getByTestId("ops-safe-mode");
    expect(card.textContent).toContain("Off");
    expect(card.textContent).toContain("3 Organizations still to record it, 1 failed once");
    const form = within(card).getByTestId("ops-safe-mode-form") as HTMLFormElement;
    expect(fieldsOf(form)).toMatchObject({ change: "safe-mode-enable" });
    expect((within(form).getByLabelText(/Type all Apps to confirm/) as HTMLInputElement).required).toBe(true);
    expect((within(form).getByLabelText(/Reason/) as HTMLInputElement).required).toBe(true);
  });

  it("shows global safe mode on, with the lift, and the global Guard level", () => {
    render(
      <GlobalSwitches
        safeMode={{ safe_mode: EXAMPLE_GLOBAL_SAFE_MODE, fanout_pending: 0, fanout_failures: 0 }}
        guard={{ guard: EXAMPLE_GLOBAL_GUARD_SWITCH, fanout_pending: 0, fanout_failures: 0 }}
      />,
    );
    const card = screen.getByTestId("ops-safe-mode");
    expect(card.textContent).toContain(EXAMPLE_GLOBAL_SAFE_MODE.reason);
    const form = within(card).getByTestId("ops-safe-mode-form") as HTMLFormElement;
    expect(fieldsOf(form)).toMatchObject({ change: "safe-mode-disable" });
    expect(within(form).queryByLabelText(/Type all Apps to confirm/)).toBeNull();
    const guard = screen.getByTestId("ops-guard");
    expect(screen.getByTestId("ops-guard-level").dataset.level).toBe("integrity_off");
    expect(guard.textContent).toContain(EXAMPLE_GLOBAL_GUARD_SWITCH.reason);
    const guardForm = within(guard).getByTestId("ops-guard-form") as HTMLFormElement;
    expect(fieldsOf(guardForm)).toMatchObject({ change: "guard" });
  });

  it("lists the operator chain and its verification", () => {
    render(
      <OperatorChain
        entries={[EXAMPLE_OPS_AUDIT_ENTRY]}
        verify={{
          verify: { valid: true, entries: 1, last_seq: 1, first_broken_seq: null },
          head: { seq: 1, hash: EXAMPLE_OPS_AUDIT_ENTRY.hash, at: EXAMPLE_OPS_AUDIT_ENTRY.at },
        }}
      />,
    );
    const row = screen.getByTestId("ops-chain-entry");
    expect(row.textContent).toContain("2026-12-09 10:00:00");
    expect(row.textContent).toContain(EXAMPLE_OPS_AUDIT_ENTRY.reason);
    expect(row.textContent).toContain(EXAMPLE_OPS_AUDIT_ENTRY.summary);
    expect(screen.getByTestId("ops-chain-verify").dataset.valid).toBe("true");
    cleanup();
    render(
      <OperatorChain
        entries={[]}
        verify={{
          verify: { valid: false, entries: 4, last_seq: 4, first_broken_seq: 3 },
          head: { seq: 4, hash: EXAMPLE_OPS_AUDIT_ENTRY.hash, at: EXAMPLE_OPS_AUDIT_ENTRY.at },
        }}
      />,
    );
    expect(screen.getByTestId("ops-chain-verify").textContent).toContain("broken at entry 3");
    expect(screen.getByTestId("ops-chain-empty")).toBeTruthy();
  });
});

describe("GuardCard typed confirmation (review L10)", () => {
  const pick = (level: string) => fireEvent.click(screen.getByDisplayValue(level));

  it("asks for the App id only when the level chosen is off", () => {
    render(<GuardCard appId={APP} own={null} global={null} />);
    expect(screen.queryByTestId("guard-typed")).toBeNull();
    pick("integrity_off");
    expect(screen.queryByTestId("guard-typed")).toBeNull();
    pick("off");
    const typed = screen.getByLabelText(`Type ${APP} to confirm`) as HTMLInputElement;
    expect(typed.name).toBe("typedApp");
    expect(typed.required).toBe(true);
    expect(typed.dataset.askAgain).toBe("");
    pick("on");
    expect(screen.queryByTestId("guard-typed")).toBeNull();
  });
});

describe("EventRow safe-mode marker (review L4)", () => {
  const renderRow = (event: typeof EXAMPLE_STORED_EVENT) =>
    render(
      <table>
        <tbody>
          <EventRow event={event} />
        </tbody>
      </table>,
    );

  it("marks an Event recorded while its App Environment was in safe mode", () => {
    renderRow({ ...EXAMPLE_STORED_EVENT, safe_mode: true });
    expect(screen.getByTestId("event-safe-mode").textContent).toBe("Safe mode");
  });

  it("shows no mark for an Event recorded outside safe mode", () => {
    renderRow(EXAMPLE_STORED_EVENT);
    expect(screen.queryByTestId("event-safe-mode")).toBeNull();
  });
});
