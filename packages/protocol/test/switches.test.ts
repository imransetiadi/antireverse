import { describe, expect, it } from "vitest";
import {
  AppSafeModeResponseSchema,
  AppSafeModeSchema,
  AUDIT_ACTIONS,
  BundlePayloadSchema,
  BundleSafeModeSchema,
  CONFLICT_REASONS,
  EXAMPLE_APP_SAFE_MODE,
  EXAMPLE_STORED_EVENT,
  OPS_AUDIT_ACTIONS,
  SAFE_MODE_HOLDERS,
  SAFE_MODE_SCOPES,
  SetSafeModeRequestSchema,
  StoredEventSchema,
  SwitchesResponseSchema,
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
      SwitchesResponseSchema.parse({ safe_mode: { app_environments: [EXAMPLE_APP_SAFE_MODE, operator] } }),
    ).toEqual({ safe_mode: { app_environments: [EXAMPLE_APP_SAFE_MODE, operator] } });
    expect(
      AppSafeModeResponseSchema.safeParse({ app_id: EXAMPLE_APP_SAFE_MODE.app_id, environment: "production" }).success,
    ).toBe(false);
  });

  it("names who holds it (D-210): the admin key or the operator; a holder is required", () => {
    expect([...SAFE_MODE_HOLDERS]).toEqual(["admin_key", "operator"]);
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
