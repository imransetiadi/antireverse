// @vitest-environment node
import {
  EXAMPLE_APP_GUARD_SWITCH,
  EXAMPLE_APP_SAFE_MODE,
  EXAMPLE_GLOBAL_GUARD_SWITCH,
  EXAMPLE_GLOBAL_SAFE_MODE,
} from "@antireverse/protocol";
import { generateKey } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { OPS_TOKEN } from "./helpers/slo.ts";

// Slice 18i, step F: the Server Actions of the kill switches. The tenant's App safe mode (typed Environment to throw,
// a reason both ways) and Guard level (a reason); the operator's global safe mode (typed "all Apps" to throw, a reason
// both ways) and global Guard level. Each checks before anything is sent; the API alone decides.

vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  setAppSafeMode: vi.fn(),
  setGuardSwitch: vi.fn(),
  setGlobalSafeMode: vi.fn(),
  setGlobalGuard: vi.fn(),
}));
vi.mock("@/lib/session.ts", () => ({
  SESSION_COOKIE: "ar_admin",
  readSession: vi.fn(),
  readSessionToken: vi.fn(),
  writeSession: vi.fn(),
  clearSession: vi.fn(),
  writeChosenOrganization: vi.fn(),
}));
const requestHeaders = vi.hoisted(() => ({
  value: new Headers({ host: "console.test", "sec-fetch-site": "same-origin" }),
}));
vi.mock("@/lib/ops-session.ts", async (original) => ({
  ...(await original<typeof import("@/lib/ops-session.ts")>()),
  readOpsSession: vi.fn(),
}));
vi.mock("next/headers", () => ({ headers: async () => requestHeaders.value }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import { setGuardSwitchAction, setSafeModeAction } from "@/app/actions.ts";
import { opsSwitchAction } from "@/app/ops/actions.ts";
import * as api from "@/lib/api.ts";
import * as opsSession from "@/lib/ops-session.ts";
import * as session from "@/lib/session.ts";

const admin = generateKey("admin").key;
const APP = EXAMPLE_APP_SAFE_MODE.app_id;
const form = (fields: Record<string, string>): FormData => {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) data.set(name, value);
  return data;
};
async function redirectOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    const match = /^REDIRECT (.+)$/.exec((error as Error).message);
    if (match) return match[1] as string;
    throw error;
  }
  throw new Error("expected a redirect");
}
const pathsOf = (state: unknown): string[] =>
  ((state as { errors?: Array<{ path: string }> } | null)?.errors ?? []).map((error) => error.path);

beforeEach(() => {
  for (const fn of [api.setAppSafeMode, api.setGuardSwitch, api.setGlobalSafeMode, api.setGlobalGuard]) {
    vi.mocked(fn).mockReset();
  }
  vi.mocked(session.readSession).mockResolvedValue(admin);
  vi.mocked(opsSession.readOpsSession).mockResolvedValue(OPS_TOKEN);
  requestHeaders.value = new Headers({ host: "console.test", "sec-fetch-site": "same-origin" });
});

describe("setSafeModeAction", () => {
  const on = {
    appId: APP,
    environment: "production",
    on: "true",
    typedEnvironment: "production",
    reason: " Rule blocks users ",
  };

  it("throws safe mode with the typed Environment and the reason, then opens the Policy page", async () => {
    vi.mocked(api.setAppSafeMode).mockResolvedValue({
      app_id: APP,
      environment: "production",
      safe_mode: EXAMPLE_APP_SAFE_MODE,
    });
    expect(await redirectOf(setSafeModeAction(null, form(on)))).toBe(`/apps/${APP}/policy?environment=production`);
    expect(api.setAppSafeMode).toHaveBeenCalledWith(admin, APP, "production", true, "Rule blocks users");
  });

  it("refuses a throw whose typed Environment does not match, and any change without a reason", async () => {
    expect(pathsOf(await setSafeModeAction(null, form({ ...on, typedEnvironment: "Production" })))).toEqual([
      "typedEnvironment",
    ]);
    expect(pathsOf(await setSafeModeAction(null, form({ ...on, reason: "  " })))).toEqual(["reason"]);
    expect(
      pathsOf(await setSafeModeAction(null, form({ appId: APP, environment: "production", on: "false", reason: "" }))),
    ).toEqual(["reason"]);
    expect(api.setAppSafeMode).not.toHaveBeenCalled();
  });

  it("lifts without a typed Environment, and says when the operator holds it", async () => {
    const lift = { appId: APP, environment: "production", on: "false", reason: "Fixed" };
    vi.mocked(api.setAppSafeMode).mockResolvedValueOnce({ app_id: APP, environment: "production", safe_mode: null });
    expect(await redirectOf(setSafeModeAction(null, form(lift)))).toBe(`/apps/${APP}/policy?environment=production`);
    expect(api.setAppSafeMode).toHaveBeenCalledWith(admin, APP, "production", false, "Fixed");

    vi.mocked(api.setAppSafeMode).mockRejectedValueOnce(new api.ConflictError("409", "safe-mode-held-by-operator"));
    const held = await setSafeModeAction(null, form(lift));
    expect(held?.errors[0]?.message).toContain("Only the Airverse operator can lift this safe mode");
    expect(held?.reason).toBe("Fixed");
  });

  it("refuses an App or Environment that is not one, before anything is sent", async () => {
    expect(pathsOf(await setSafeModeAction(null, form({ ...on, appId: "nope" })))).toEqual([""]);
    expect(pathsOf(await setSafeModeAction(null, form({ ...on, environment: "prod" })))).toEqual([""]);
    expect(api.setAppSafeMode).not.toHaveBeenCalled();
  });
});

describe("setGuardSwitchAction", () => {
  it("sets the level with the reason, then opens the App's Guard card", async () => {
    vi.mocked(api.setGuardSwitch).mockResolvedValue({ app_id: APP, guard_switch: EXAMPLE_APP_GUARD_SWITCH });
    expect(
      await redirectOf(
        setGuardSwitchAction(null, form({ appId: APP, level: "off", reason: "Checkout", typedApp: APP })),
      ),
    ).toBe(`/apps/${APP}/setup#guard`);
    expect(api.setGuardSwitch).toHaveBeenCalledWith(admin, APP, "off", "Checkout");
  });

  it("turns Guard off only with the App id typed exactly; other levels need no phrase (review L10)", async () => {
    vi.mocked(api.setGuardSwitch).mockResolvedValue({ app_id: APP, guard_switch: EXAMPLE_APP_GUARD_SWITCH });
    for (const typedApp of [undefined, "", ` ${APP}`, APP.toUpperCase(), "off"]) {
      const fields: Record<string, string> = { appId: APP, level: "off", reason: "Checkout" };
      if (typedApp !== undefined) fields.typedApp = typedApp;
      const state = await setGuardSwitchAction(null, form(fields));
      expect(pathsOf(state)).toEqual(["typedApp"]);
      expect(state?.errors[0]?.message).toContain("Type the App id exactly as shown");
    }
    expect(api.setGuardSwitch).not.toHaveBeenCalled();
    for (const level of ["on", "integrity_off"]) {
      await redirectOf(setGuardSwitchAction(null, form({ appId: APP, level, reason: "Why" })));
      expect(api.setGuardSwitch).toHaveBeenLastCalledWith(admin, APP, level, "Why");
    }
  });

  it("refuses an unknown level and a missing reason; names the operator's hold", async () => {
    expect(pathsOf(await setGuardSwitchAction(null, form({ appId: APP, level: "half", reason: "x" })))).toEqual([
      "level",
    ]);
    expect(pathsOf(await setGuardSwitchAction(null, form({ appId: APP, level: "on", reason: "" })))).toEqual([
      "reason",
    ]);
    expect(api.setGuardSwitch).not.toHaveBeenCalled();
    vi.mocked(api.setGuardSwitch).mockRejectedValueOnce(new api.ConflictError("409", "guard-switch-held-by-operator"));
    const held = await setGuardSwitchAction(null, form({ appId: APP, level: "on", reason: "Back" }));
    expect(held?.errors[0]?.message).toContain("Only the Airverse operator can change this Guard level");
  });
});

describe("opsSwitchAction", () => {
  it("throws global safe mode only with all Apps typed, and lifts it with a reason", async () => {
    const state = { safe_mode: EXAMPLE_GLOBAL_SAFE_MODE, fanout_pending: 0, fanout_failures: 0 };
    expect(
      pathsOf(await opsSwitchAction(null, form({ change: "safe-mode-enable", typed: "all apps", reason: "R7" }))),
    ).toEqual(["typed"]);
    expect(api.setGlobalSafeMode).not.toHaveBeenCalled();

    vi.mocked(api.setGlobalSafeMode).mockResolvedValue(state);
    expect(
      await redirectOf(opsSwitchAction(null, form({ change: "safe-mode-enable", typed: "all Apps", reason: " R7 " }))),
    ).toBe("/ops?switch=safe-mode-enable");
    expect(api.setGlobalSafeMode).toHaveBeenCalledWith(OPS_TOKEN, true, "R7");

    expect(await redirectOf(opsSwitchAction(null, form({ change: "safe-mode-disable", reason: "Back" })))).toBe(
      "/ops?switch=safe-mode-disable",
    );
    expect(api.setGlobalSafeMode).toHaveBeenLastCalledWith(OPS_TOKEN, false, "Back");
  });

  it("sets the global Guard level, typed all Apps unless it goes back on", async () => {
    vi.mocked(api.setGlobalGuard).mockResolvedValue({
      guard: EXAMPLE_GLOBAL_GUARD_SWITCH,
      fanout_pending: 0,
      fanout_failures: 0,
    });
    expect(pathsOf(await opsSwitchAction(null, form({ change: "guard", level: "off", reason: "x" })))).toEqual([
      "typed",
    ]);
    expect(
      await redirectOf(
        opsSwitchAction(null, form({ change: "guard", level: "integrity_off", typed: "all Apps", reason: "Slow" })),
      ),
    ).toBe("/ops?switch=guard");
    expect(api.setGlobalGuard).toHaveBeenCalledWith(OPS_TOKEN, "integrity_off", "Slow");
    expect(await redirectOf(opsSwitchAction(null, form({ change: "guard", level: "on", reason: "Fixed" })))).toBe(
      "/ops?switch=guard",
    );
    expect(pathsOf(await opsSwitchAction(null, form({ change: "guard", level: "half", reason: "x" })))).toEqual([
      "level",
    ]);
  });

  it("refuses a form another site sent, and a missing reason, before anything is sent", async () => {
    requestHeaders.value = new Headers({ host: "console.test", "sec-fetch-site": "cross-site" });
    expect(pathsOf(await opsSwitchAction(null, form({ change: "safe-mode-disable", reason: "x" })))).toEqual([""]);
    requestHeaders.value = new Headers({ host: "console.test", "sec-fetch-site": "same-origin" });
    expect(pathsOf(await opsSwitchAction(null, form({ change: "safe-mode-disable", reason: "" })))).toEqual(["reason"]);
    expect(api.setGlobalSafeMode).not.toHaveBeenCalled();
  });
});
