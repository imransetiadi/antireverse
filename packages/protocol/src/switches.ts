// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { GUARD_LEVELS } from "./attestation.ts";
import { ENVIRONMENTS, ID_PATTERNS } from "./constants.ts";
import { deepFreeze, isoDateTime, text } from "./shared.ts";

// The kill switches of slice 18i. Step B: App safe mode (D-197 to D-200, D-207, D-209). While an App Environment is in
// safe mode the API serves its bundle with every Rule (plain, signature, limit) and every Virtual patch in Monitor, and
// an informational `safe_mode` member; Containment blocks keep enforcing (D-198). The stored Policy is not touched: no
// new version, and lifting serves the stored modes again. It holds until a person lifts it (D-200). The admin key
// throws and lifts it with a reason in `X-Airverse-Reason` (D-209); so does the operator, with `{ reason }`
// (`ProveOperatorRequestSchema`, the body of every operator switch).

/**
 * Why a bundle is served in safe mode: its own App Environment (`app`), every App Environment (`global`, slice 18i
 * step C), or both at once.
 */
export const SAFE_MODE_SCOPES = deepFreeze(["app", "global", "both"] as const);
export type SafeModeScope = (typeof SAFE_MODE_SCOPES)[number];

/**
 * The bundle's optional `safe_mode` member (D-197): informational. The modes the bundle carries already say what
 * Shield does; a Shield that knows the member reports it, and one that does not (Shield 0.1.0, which ignores unknown
 * members) applies the same Monitor modes. `since`: when the earliest switch in force was thrown.
 */
export const BundleSafeModeSchema = z.object({
  scope: z.enum(SAFE_MODE_SCOPES),
  since: z.iso.datetime(),
});
export type BundleSafeMode = z.infer<typeof BundleSafeModeSchema>;

/** Body of `PUT /v1/apps/:appId/environments/:environment/safe-mode` (admin key; a reason in the header, both ways). */
export const SetSafeModeRequestSchema = z.object({ on: z.boolean() });
export type SetSafeModeRequest = z.infer<typeof SetSafeModeRequestSchema>;

/** Who threw a switch: one of the Organization's admin keys, one of its signed-in members (slice 24a), or the operator. */
export const SwitchActorSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("admin_key"), key_id: z.string().regex(ID_PATTERNS.key) }),
  z.object({ kind: z.literal("user"), user_id: z.string().regex(ID_PATTERNS.usr) }),
  z.object({ kind: z.literal("operator") }),
]);
export type SwitchActor = z.infer<typeof SwitchActorSchema>;

/**
 * Who holds an App Environment's safe mode (D-210): one the operator holds is lifted by the operator only (an admin
 * key's or a member's lift is a 409 `conflict`, reason `safe-mode-held-by-operator`); one an admin key or a member
 * (`user`, slice 24a) holds, by any admin key, member or the operator. The thrower holds it; an operator throw over a
 * safe mode the Organization holds makes the operator the holder of the same period.
 */
export const SAFE_MODE_HOLDERS = deepFreeze(["admin_key", "user", "operator"] as const);
export type SafeModeHolder = (typeof SAFE_MODE_HOLDERS)[number];

/** One App Environment in safe mode: since when, why, who threw it, and who holds it now (D-210). */
export const AppSafeModeSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  environment: z.enum(ENVIRONMENTS),
  since: isoDateTime(),
  reason: text(500).min(1),
  actor: SwitchActorSchema,
  held_by: z.enum(SAFE_MODE_HOLDERS),
});
export type AppSafeMode = z.infer<typeof AppSafeModeSchema>;

/** 200 of the App safe-mode switch, admin key or operator: the App Environment's state after the request. */
export const AppSafeModeResponseSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  environment: z.enum(ENVIRONMENTS),
  /** Null: not in safe mode. */
  safe_mode: AppSafeModeSchema.nullable(),
});
export type AppSafeModeResponse = z.infer<typeof AppSafeModeResponseSchema>;

/**
 * Global safe mode (slice 18i, step C; D-199 to D-201): every App Environment of every Organization in safe mode at
 * once, the synthetic probe's Organization excepted (D-201). The operator's only (`POST /v1/ops/safe-mode/enable` and
 * `…/disable`, `{ reason }`); it holds until the operator lifts it (D-200). An App Environment is in safe mode when
 * its own App safe mode OR global safe mode holds; lifting one leaves the other (the bundle's `scope` says which).
 */
export const GlobalSafeModeSchema = z.object({
  since: isoDateTime(),
  reason: text(500).min(1),
  actor: z.object({ kind: z.literal("operator") }),
});
export type GlobalSafeMode = z.infer<typeof GlobalSafeModeSchema>;

// Slice 18i, step D (D-202, D-203, D-209): the Guard kill switch. Per App — not per Environment: Guard's challenge names
// the App only — by the admin key (`PUT /v1/apps/:appId/guard-switch` `{ level }`, a reason in `X-Airverse-Reason`) or
// the operator (`POST /v1/ops/guard/apps/:appId` `{ level, reason }`); global by the operator only
// (`POST /v1/ops/guard` `{ level, reason }`), the probe's Organization excepted (as global safe mode, D-201). The App's
// effective level is the stricter of its own and the global one (`off` over `integrity_off` over `on`). A level the
// operator set on an App is the operator's to change (as D-210): the admin key's change is a 409 `conflict`, reason
// `guard-switch-held-by-operator`. A switch at `on` is reported as null.

/** Body of `PUT /v1/apps/:appId/guard-switch` (admin key; a reason in the header). */
export const SetGuardSwitchRequestSchema = z.object({ level: z.enum(GUARD_LEVELS) });
export type SetGuardSwitchRequest = z.infer<typeof SetGuardSwitchRequestSchema>;

/** Body of the operator's Guard switches, per App and global. */
export const OpsGuardSwitchRequestSchema = z.object({ level: z.enum(GUARD_LEVELS), reason: text(500).min(1) });
export type OpsGuardSwitchRequest = z.infer<typeof OpsGuardSwitchRequestSchema>;

/** A level other than on. */
const GuardSwitchedLevelSchema = z.enum(["integrity_off", "off"]);

/** One App's own Guard switch, while not on: the level, since when, why, who set it and who holds it. */
export const AppGuardSwitchSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  level: GuardSwitchedLevelSchema,
  since: isoDateTime(),
  reason: text(500).min(1),
  actor: SwitchActorSchema,
  held_by: z.enum(SAFE_MODE_HOLDERS),
});
export type AppGuardSwitch = z.infer<typeof AppGuardSwitchSchema>;

/** 200 of the App's Guard switch, admin key or operator: its own switch after the request; null when on. */
export const AppGuardSwitchResponseSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  guard_switch: AppGuardSwitchSchema.nullable(),
});
export type AppGuardSwitchResponse = z.infer<typeof AppGuardSwitchResponseSchema>;

/** The global Guard switch, while not on: the operator's. */
export const GlobalGuardSwitchSchema = z.object({
  level: GuardSwitchedLevelSchema,
  since: isoDateTime(),
  reason: text(500).min(1),
  actor: z.object({ kind: z.literal("operator") }),
});
export type GlobalGuardSwitch = z.infer<typeof GlobalGuardSwitchSchema>;

/** `GET /v1/ops/guard` and the answer of the operator's global Guard switch; the fan-outs as `OpsSafeModeStateSchema`. */
export const OpsGuardStateSchema = z.object({
  guard: GlobalGuardSwitchSchema.nullable(),
  fanout_pending: z.int().min(0),
  fanout_failures: z.int().min(0),
});
export type OpsGuardState = z.infer<typeof OpsGuardStateSchema>;

/** An App whose Guard an admin key turned off. */
export const EXAMPLE_APP_GUARD_SWITCH: AppGuardSwitch = deepFreeze({
  app_id: "app_0123456789abcdef01234567",
  level: "off",
  since: "2026-12-09T12:00:00.000Z",
  reason: "Guard breaks the checkout page in one browser; investigating.",
  actor: { kind: "admin_key", key_id: "key_0123456789abcdef01234567" },
  held_by: "admin_key",
});

/** The global Guard switch thrown by the operator. */
export const EXAMPLE_GLOBAL_GUARD_SWITCH: GlobalGuardSwitch = deepFreeze({
  level: "integrity_off",
  since: "2026-12-09T13:00:00.000Z",
  reason: "Integrity collector release 0.1.0 hashes too slowly on low-end phones.",
  actor: { kind: "operator" },
});

/**
 * `GET /v1/switches` (admin key): the switches in force for the Organization. `safe_mode.global`: global safe mode, or
 * null (always null for the probe's Organization, which it exempts); `safe_mode.app_environments`: its App Environments
 * in their own safe mode, oldest first. `guard.global`: the global Guard switch, or null when on (always for the probe's
 * Organization); `guard.apps`: its Apps whose own Guard switch is not on, oldest first.
 */
export const SwitchesResponseSchema = z.object({
  safe_mode: z.object({ global: GlobalSafeModeSchema.nullable(), app_environments: z.array(AppSafeModeSchema) }),
  guard: z.object({ global: GlobalGuardSwitchSchema.nullable(), apps: z.array(AppGuardSwitchSchema) }),
});
export type SwitchesResponse = z.infer<typeof SwitchesResponseSchema>;

/** An App Environment put in safe mode by an admin key. */
export const EXAMPLE_APP_SAFE_MODE: AppSafeMode = deepFreeze({
  app_id: "app_0123456789abcdef01234567",
  environment: "production",
  since: "2026-12-09T10:00:00.000Z",
  reason: "Rule rul_0123456789abcdef01234567 blocks real users at checkout; investigating.",
  actor: { kind: "admin_key", key_id: "key_0123456789abcdef01234567" },
  held_by: "admin_key",
});

/**
 * `GET /v1/ops/safe-mode` and the answer of the operator's global switch: global safe mode or null, and how many
 * fan-outs of a global switch to the Organizations' chains are not complete yet (D-205: the switch takes effect at
 * once; one entry in each affected Organization's chain follows, in batches, resumed at start until done).
 */
export const OpsSafeModeStateSchema = z.object({
  safe_mode: GlobalSafeModeSchema.nullable(),
  fanout_pending: z.int().min(0),
  /**
   * Targets of a pending fan-out whose entry failed to be written at least once (review L4): each is skipped, the
   * others go on, and it is tried again at the next run.
   */
  fanout_failures: z.int().min(0),
});
export type OpsSafeModeState = z.infer<typeof OpsSafeModeStateSchema>;

/** Global safe mode thrown by the operator. */
export const EXAMPLE_GLOBAL_SAFE_MODE: GlobalSafeMode = deepFreeze({
  since: "2026-12-09T11:00:00.000Z",
  reason: "Platform release 7 blocks real users across tenants; rolling back.",
  actor: { kind: "operator" },
});

/**
 * D-211 (the owner): the reminder an Organization's alert channels receive once an App Environment's safe mode has held
 * a whole number of days, then once a day while it holds (D-200). `held_by`: who can lift it (D-210).
 */
export const SafeModeReminderAlertSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  environment: z.enum(ENVIRONMENTS),
  since: isoDateTime(),
  days: z.int().min(1),
  reason: text(500).min(1),
  held_by: z.enum(SAFE_MODE_HOLDERS),
});
export type SafeModeReminderAlert = z.infer<typeof SafeModeReminderAlertSchema>;

/** An App Environment in safe mode for two days, thrown and held by an admin key. */
export const EXAMPLE_SAFE_MODE_REMINDER_ALERT: SafeModeReminderAlert = deepFreeze({
  app_id: EXAMPLE_APP_SAFE_MODE.app_id,
  environment: EXAMPLE_APP_SAFE_MODE.environment,
  since: EXAMPLE_APP_SAFE_MODE.since,
  days: 2,
  reason: EXAMPLE_APP_SAFE_MODE.reason,
  held_by: "admin_key",
});
