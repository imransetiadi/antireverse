import { describe, expect, it } from "vitest";
import {
  AppGuardSwitchResponseSchema,
  AppGuardSwitchSchema,
  AppSafeModeResponseSchema,
  AppSafeModeSchema,
  AUDIT_ACTIONS,
  BundlePayloadSchema,
  BundleSafeModeSchema,
  CONFLICT_REASONS,
  EXAMPLE_APP_GUARD_SWITCH,
  EXAMPLE_APP_SAFE_MODE,
  EXAMPLE_GLOBAL_GUARD_SWITCH,
  EXAMPLE_GLOBAL_SAFE_MODE,
  EXAMPLE_SAFE_MODE_REMINDER_ALERT,
  EXAMPLE_STORED_EVENT,
  GlobalGuardSwitchSchema,
  GlobalSafeModeSchema,
  OPS_AUDIT_ACTIONS,
  OpsGuardStateSchema,
  OpsGuardSwitchRequestSchema,
  OpsSafeModeStateSchema,
  SAFE_MODE_HOLDERS,
  SAFE_MODE_SCOPES,
  SafeModeReminderAlertSchema,
  SetGuardSwitchRequestSchema,
  SetSafeModeRequestSchema,
  StoredEventSchema,
  SwitchesResponseSchema,
  WebhookAlertPayloadSchema,
} from "../src/index.ts";

// Slice 18i, step B: App safe mode. The bundle's optional, informational `safe_mode` member (D-197), the admin key's
// switch, the tenant's read of its switches, and the Events marked as recorded during safe mode (D-207).

const SINCE = "2026-12-09T10:00:00.000Z";
const PAYLOAD = {
  format: 1,
  audience: "0123456789abcdef0123456789abcdef",
  epoch: "fedcba9876543210fedcba9876543210",
  app_id: "app_0123456789abcdef01234567",
  environment: "production",
  version: 3,
  issued_at: SINCE,
  not_after: "2026-12-16T10:00:00.000Z",
  rules: [{ id: "rul_0123456789abcdef01234567", path: "/api/admin/**", methods: [], action: "block", mode: "monitor" }],
} as const;

describe("App safe mode in the protocol", () => {
  it("scopes: one App Environment, every one (global, step C), or both at once", () => {
    expect([...SAFE_MODE_SCOPES]).toEqual(["app", "global", "both"]);
  });

  it("the bundle carries an optional safe_mode member, kept by the schema, and a bundle without it is as before", () => {
    const parsed = BundlePayloadSchema.parse({ ...PAYLOAD, safe_mode: { scope: "app", since: SINCE } });
    expect(parsed.safe_mode).toEqual({ scope: "app", since: SINCE });
    expect(BundlePayloadSchema.parse(PAYLOAD)).not.toHaveProperty("safe_mode");
  });

  it("refuses a safe_mode member of an unknown scope or without a time", () => {
    expect(BundleSafeModeSchema.safeParse({ scope: "everything", since: SINCE }).success).toBe(false);
    expect(BundleSafeModeSchema.safeParse({ scope: "app" }).success).toBe(false);
    expect(BundlePayloadSchema.safeParse({ ...PAYLOAD, safe_mode: { scope: "app", since: "yesterday" } }).success).toBe(
      false,
    );
  });

  it("the admin switch takes on: true or false, and nothing else", () => {
    expect(SetSafeModeRequestSchema.parse({ on: true })).toEqual({ on: true });
    expect(SetSafeModeRequestSchema.parse({ on: false })).toEqual({ on: false });
    expect(SetSafeModeRequestSchema.safeParse({}).success).toBe(false);
    expect(SetSafeModeRequestSchema.safeParse({ on: "yes" }).success).toBe(false);
  });

  it("an App Environment in safe mode names who threw it, when and why; the response and the switches read hold it", () => {
    expect(EXAMPLE_APP_SAFE_MODE.actor).toEqual({ kind: "admin_key", key_id: expect.stringMatching(/^key_/) });
    const response = AppSafeModeResponseSchema.parse({
      app_id: EXAMPLE_APP_SAFE_MODE.app_id,
      environment: EXAMPLE_APP_SAFE_MODE.environment,
      safe_mode: EXAMPLE_APP_SAFE_MODE,
    });
    expect(response.safe_mode).toEqual(EXAMPLE_APP_SAFE_MODE);
    const lifted = AppSafeModeResponseSchema.parse({
      app_id: EXAMPLE_APP_SAFE_MODE.app_id,
      environment: "staging",
      safe_mode: null,
    });
    expect(lifted.safe_mode).toBeNull();
    const operator = { ...EXAMPLE_APP_SAFE_MODE, actor: { kind: "operator" }, held_by: "operator" };
    expect(
      SwitchesResponseSchema.parse({
        safe_mode: { global: null, app_environments: [EXAMPLE_APP_SAFE_MODE, operator] },
        guard: { global: null, apps: [] },
      }),
    ).toEqual({
      safe_mode: { global: null, app_environments: [EXAMPLE_APP_SAFE_MODE, operator] },
      guard: { global: null, apps: [] },
    });
    expect(
      AppSafeModeResponseSchema.safeParse({ app_id: EXAMPLE_APP_SAFE_MODE.app_id, environment: "production" }).success,
    ).toBe(false);
  });

  it("names who holds it (D-210): the admin key or the operator; a holder is required", () => {
    expect([...SAFE_MODE_HOLDERS]).toEqual(["admin_key", "user", "operator"]);
    expect(EXAMPLE_APP_SAFE_MODE.held_by).toBe("admin_key");
    const { held_by: _held, ...withoutHolder } = EXAMPLE_APP_SAFE_MODE;
    expect(AppSafeModeSchema.safeParse(withoutHolder).success).toBe(false);
    expect(AppSafeModeSchema.safeParse({ ...EXAMPLE_APP_SAFE_MODE, held_by: "someone" }).success).toBe(false);
    // An admin key's lift of a safe mode the operator holds is a 409 conflict with its own reason.
    expect(CONFLICT_REASONS).toContain("safe-mode-held-by-operator");
  });

  it("both actions are in the Organizations' list and in the operator chain's", () => {
    expect(AUDIT_ACTIONS).toContain("app.safe_mode.enable");
    expect(AUDIT_ACTIONS).toContain("app.safe_mode.disable");
    expect(OPS_AUDIT_ACTIONS).toContain("app.safe_mode.enable");
    expect(OPS_AUDIT_ACTIONS).toContain("app.safe_mode.disable");
  });

  it("a stored Event may be marked as recorded during safe mode; only true is a mark", () => {
    const stored = { ...EXAMPLE_STORED_EVENT };
    const base = StoredEventSchema.safeParse(stored);
    expect(base.success, JSON.stringify(base.error?.issues)).toBe(true);
    expect(StoredEventSchema.parse({ ...stored, safe_mode: true }).safe_mode).toBe(true);
    expect(StoredEventSchema.safeParse({ ...stored, safe_mode: false }).success).toBe(false);
  });
});

// Slice 18i, step C: global safe mode (D-199 to D-201). The operator's only; the tenant's switches read shows it (the
// actor is always the operator), and the operator's read says how many fan-outs to the Organizations' chains are
// still pending (D-205).
describe("global safe mode in the protocol", () => {
  it("names when, why and that the operator threw it; nothing else may throw it", () => {
    expect(GlobalSafeModeSchema.parse(EXAMPLE_GLOBAL_SAFE_MODE)).toEqual(EXAMPLE_GLOBAL_SAFE_MODE);
    expect(EXAMPLE_GLOBAL_SAFE_MODE.actor).toEqual({ kind: "operator" });
    expect(
      GlobalSafeModeSchema.safeParse({
        ...EXAMPLE_GLOBAL_SAFE_MODE,
        actor: { kind: "admin_key", key_id: "key_0123456789abcdef01234567" },
      }).success,
    ).toBe(false);
    expect(GlobalSafeModeSchema.safeParse({ ...EXAMPLE_GLOBAL_SAFE_MODE, reason: "" }).success).toBe(false);
  });

  it("the tenant's switches read carries it, or null; it is required", () => {
    const read = SwitchesResponseSchema.parse({
      safe_mode: { global: EXAMPLE_GLOBAL_SAFE_MODE, app_environments: [] },
      guard: { global: null, apps: [] },
    });
    expect(read.safe_mode.global).toEqual(EXAMPLE_GLOBAL_SAFE_MODE);
    expect(
      SwitchesResponseSchema.safeParse({ safe_mode: { app_environments: [] }, guard: { global: null, apps: [] } })
        .success,
    ).toBe(false);
  });

  it("the operator's state: global safe mode or null, the fan-outs still pending and the targets that failed", () => {
    const state = { safe_mode: EXAMPLE_GLOBAL_SAFE_MODE, fanout_pending: 1, fanout_failures: 2 };
    expect(OpsSafeModeStateSchema.parse(state)).toEqual(state);
    expect(OpsSafeModeStateSchema.safeParse({ safe_mode: null, fanout_pending: -1, fanout_failures: 0 }).success).toBe(
      false,
    );
    expect(OpsSafeModeStateSchema.safeParse({ safe_mode: null, fanout_pending: 0 }).success).toBe(false);
  });

  // D-211 (the owner): an App Environment's safe mode that has held a whole day is reminded of, once a day, on the
  // Organization's alert channels: a new kind of alert.
  it("the alert channels' payload has a safe_mode.reminder kind carrying the reminder, and no Incident", () => {
    const payload = {
      type: "safe_mode.reminder",
      incident: null,
      console_url: "https://console.example/apps/app_0123456789abcdef01234567/policy",
      reminder: EXAMPLE_SAFE_MODE_REMINDER_ALERT,
    };
    expect(WebhookAlertPayloadSchema.parse(payload)).toEqual(payload);
    expect(SafeModeReminderAlertSchema.parse(EXAMPLE_SAFE_MODE_REMINDER_ALERT)).toEqual(
      EXAMPLE_SAFE_MODE_REMINDER_ALERT,
    );
    expect(WebhookAlertPayloadSchema.safeParse({ ...payload, reminder: undefined }).success).toBe(false);
    expect(WebhookAlertPayloadSchema.safeParse({ ...payload, console_url: null }).success).toBe(false);
    expect(SafeModeReminderAlertSchema.safeParse({ ...EXAMPLE_SAFE_MODE_REMINDER_ALERT, days: 0 }).success).toBe(false);
    // The two kinds there were keep their shape.
    expect(WebhookAlertPayloadSchema.parse({ type: "test", incident: null, console_url: null })).toEqual({
      type: "test",
      incident: null,
      console_url: null,
    });
  });

  it("both actions are in the Organizations' list (the fan-out's entries) and in the operator chain's", () => {
    expect(AUDIT_ACTIONS).toContain("platform.safe_mode.enable");
    expect(AUDIT_ACTIONS).toContain("platform.safe_mode.disable");
    expect(OPS_AUDIT_ACTIONS).toContain("platform.safe_mode.enable");
    expect(OPS_AUDIT_ACTIONS).toContain("platform.safe_mode.disable");
  });
});

// Slice 18i, step D (D-203, D-205, D-209): the Guard kill switch per App (admin key or operator) and global (operator);
// the tenant's switches read shows both, and the operator's state the fan-outs still pending.
describe("the Guard kill switch in the protocol", () => {
  it("the admin switch takes a level and nothing else; the operator's a level and a reason", () => {
    for (const level of ["on", "integrity_off", "off"] as const) {
      expect(SetGuardSwitchRequestSchema.parse({ level })).toEqual({ level });
      expect(OpsGuardSwitchRequestSchema.parse({ level, reason: "Bad Guard release" })).toEqual({
        level,
        reason: "Bad Guard release",
      });
    }
    expect(SetGuardSwitchRequestSchema.safeParse({ level: "collectors_off" }).success).toBe(false);
    expect(SetGuardSwitchRequestSchema.safeParse({}).success).toBe(false);
    expect(OpsGuardSwitchRequestSchema.safeParse({ level: "off" }).success).toBe(false);
    expect(OpsGuardSwitchRequestSchema.safeParse({ level: "off", reason: "" }).success).toBe(false);
  });

  it("an App's switch names its level (never on), who set it, when, why and who holds it", () => {
    expect(AppGuardSwitchSchema.parse(EXAMPLE_APP_GUARD_SWITCH)).toEqual(EXAMPLE_APP_GUARD_SWITCH);
    expect(AppGuardSwitchSchema.safeParse({ ...EXAMPLE_APP_GUARD_SWITCH, level: "on" }).success).toBe(false);
    expect(AppGuardSwitchSchema.safeParse({ ...EXAMPLE_APP_GUARD_SWITCH, held_by: "someone" }).success).toBe(false);
    const response = { app_id: EXAMPLE_APP_GUARD_SWITCH.app_id, guard_switch: EXAMPLE_APP_GUARD_SWITCH };
    expect(AppGuardSwitchResponseSchema.parse(response)).toEqual(response);
    expect(AppGuardSwitchResponseSchema.parse({ ...response, guard_switch: null }).guard_switch).toBeNull();
    expect(CONFLICT_REASONS).toContain("guard-switch-held-by-operator");
  });

  it("the global switch is the operator's; the switches read carries both, required", () => {
    expect(GlobalGuardSwitchSchema.parse(EXAMPLE_GLOBAL_GUARD_SWITCH)).toEqual(EXAMPLE_GLOBAL_GUARD_SWITCH);
    expect(
      GlobalGuardSwitchSchema.safeParse({
        ...EXAMPLE_GLOBAL_GUARD_SWITCH,
        actor: { kind: "admin_key", key_id: "key_0123456789abcdef01234567" },
      }).success,
    ).toBe(false);
    const read = {
      safe_mode: { global: null, app_environments: [] },
      guard: { global: EXAMPLE_GLOBAL_GUARD_SWITCH, apps: [EXAMPLE_APP_GUARD_SWITCH] },
    };
    expect(SwitchesResponseSchema.parse(read)).toEqual(read);
    expect(SwitchesResponseSchema.safeParse({ safe_mode: read.safe_mode }).success).toBe(false);
    const state = { guard: EXAMPLE_GLOBAL_GUARD_SWITCH, fanout_pending: 0, fanout_failures: 0 };
    expect(OpsGuardStateSchema.parse(state)).toEqual(state);
    expect(OpsGuardStateSchema.parse({ ...state, guard: null }).guard).toBeNull();
  });

  it("both actions are in the Organizations' list and in the operator chain's", () => {
    expect(AUDIT_ACTIONS).toContain("guard.switch.update");
    expect(AUDIT_ACTIONS).toContain("platform.guard.update");
    expect(OPS_AUDIT_ACTIONS).toContain("guard.switch.update");
    expect(OPS_AUDIT_ACTIONS).toContain("platform.guard.update");
  });
});
