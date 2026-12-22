import {
  type AppSafeMode,
  type AppSafeModeResponse,
  ENVIRONMENTS,
  ID_PATTERNS,
  SetSafeModeRequestSchema,
  type SwitchesResponse,
} from "@antireverse/protocol";
import { Hono } from "hono";
import { audit, auditActor, reasonMissing } from "../audit.ts";
import { type AppEnv, appScope, requireKey, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db, Queryable } from "../db/db.ts";
import { problem } from "../problem.ts";
import { findApp } from "../stores/apps.ts";
import { globalGuardSwitch, listAppGuardSwitches } from "../stores/guard-switch.ts";
import {
  activeSafeMode,
  disableSafeMode,
  enableSafeMode,
  globalSafeMode,
  listActiveSafeModes,
  type SafeModeActor,
  type SafeModeScope,
} from "../stores/safe-mode.ts";
import { validateJson } from "../validate.ts";

// Slice 18i, step B: App safe mode (D-197 to D-200, D-207, D-209).
// - `PUT /v1/apps/:appId/environments/:environment/safe-mode` (admin key) `{ on }`: throws (`true`) or lifts (`false`)
//   App safe mode for one App Environment. A reason is required both ways (`X-Airverse-Reason`, D-209). A change
//   writes one entry in the Organization's chain (`app.safe_mode.enable` / `.disable`, target the App); a request that
//   changes nothing (thrown already, or nothing to lift) writes none and answers the state as it is. Another
//   Organization's App, an unknown App or Environment: 404. While on, the App Environment's bundle is served with every
//   Rule and Virtual patch in Monitor (`servedModes`); the stored Policy is not touched. It holds until lifted (D-200).
//   D-210 (the owner): a safe mode the operator holds (`held_by`) is lifted by the operator only — the admin key's lift
//   is a 409 `conflict`, reason `safe-mode-held-by-operator`, and writes nothing; its throw answers the state as it is.
// - `GET /v1/switches` (admin key): the switches in force for the Organization (`SwitchesResponseSchema`): global safe
//   mode as it applies to it (slice 18i, step C; null for the probe's Organization, D-201) and its App Environments in
//   their own safe mode; and (step D) the global Guard switch as it applies to it and its Apps' own Guard switches.
// The operator's switch is in routes/ops.ts; both go through `switchAppSafeMode`.

/** The App Environment named by a path, or null when it cannot be one. */
export function safeModeScopeOf(organizationId: string, appId: string, environment: string): SafeModeScope | null {
  const known = ENVIRONMENTS.find((candidate) => candidate === environment);
  return known === undefined || !ID_PATTERNS.app.test(appId) ? null : { organizationId, appId, environment: known };
}

export interface SafeModeOutcome {
  /**
   * Whether the state changed: only a change is an administrative change of the Organization. The operator taking
   * over an admin-held period (D-210) is one: the Organization can no longer lift it.
   */
  changed: boolean;
  /** An admin key asked to lift a period the operator holds (D-210): refused, nothing changed. */
  held?: true;
  /** The state after the request; null when not in safe mode. */
  state: AppSafeMode | null;
  /** What the entries say. */
  summary: string;
}

/**
 * Throws (`on`) or lifts App safe mode in the caller's transaction, whose tenant is the scope's Organization. Writes no
 * entry: the caller writes the Organization's (on a change) and, for the operator, the operator chain's.
 */
export async function switchAppSafeMode(
  q: Queryable,
  scope: SafeModeScope,
  change: { on: boolean; at: Date; reason: string; actor: SafeModeActor },
): Promise<SafeModeOutcome> {
  const where = `the ${scope.environment} environment of App ${scope.appId}`;
  if (change.on) {
    const { changed, takenOver, state } = await enableSafeMode(q, scope, change);
    if (takenOver) {
      return {
        changed: true,
        state,
        summary: `Took over the safe mode of ${where}, in force since ${state.since}: from now on only the operator can lift it.`,
      };
    }
    return {
      changed,
      state,
      summary: `Put ${where} in safe mode: every Rule and Virtual patch only observes; Containments still block${
        changed ? "" : " (it was in safe mode already)"
      }.`,
    };
  }
  const lifted = await disableSafeMode(q, scope, change);
  if (lifted === "held") {
    return {
      changed: false,
      held: true,
      state: await activeSafeMode(q, scope),
      summary: `Refused to take ${where} out of safe mode: the operator holds it.`,
    };
  }
  return {
    changed: lifted !== null,
    state: null,
    summary:
      lifted === null
        ? `Took ${where} out of safe mode (it was not in safe mode).`
        : `Took ${where} out of safe mode, in force since ${lifted.since}: the stored modes apply again.`,
  };
}

export function safeModeRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  const stepUp = requireStepUp(db);

  routes.put(
    "/v1/apps/:appId/environments/:environment/safe-mode",
    admin,
    stepUp,
    limitBody(),
    validateJson(SetSafeModeRequestSchema),
    async (c) => {
      const { organizationId, actor: who } = c.var.principal;
      const scope = safeModeScopeOf(organizationId, c.req.param("appId"), c.req.param("environment"));
      if (scope === null) return problem(c, "not-found");
      const missing = reasonMissing(c);
      if (missing !== null) return missing;
      const actor = auditActor(c);
      const { on } = c.req.valid("json");
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        // Another Organization's App is invisible to this transaction: "not found" like any other.
        if ((await findApp(q, scope.appId)) === null) return null;
        const result = await switchAppSafeMode(q, scope, {
          on,
          at,
          reason: actor.reason as string,
          actor: who,
        });
        if (result.changed) {
          await audit(q, actor, {
            action: on ? "app.safe_mode.enable" : "app.safe_mode.disable",
            target: { kind: "app", id: scope.appId },
            appId: scope.appId,
            summary: result.summary,
            at,
          });
        }
        return result;
      });
      if (outcome === null) return problem(c, "not-found");
      // D-210: a safe mode the operator holds is the operator's to lift.
      if (outcome.held === true) return problem(c, "conflict", undefined, "safe-mode-held-by-operator");
      return c.json({
        app_id: scope.appId,
        environment: scope.environment,
        safe_mode: outcome.state,
      } satisfies AppSafeModeResponse);
    },
  );

  routes.get("/v1/switches", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const read = await db.tx({ organizationId }, async (q) => {
      // Slice 26i: a Member sees the global switches, and of the Apps' own those of the Apps granted to them.
      const scope = await appScope(q, c.var.principal);
      const visible = <T extends { app_id: string }>(rows: T[]): T[] =>
        scope === null ? rows : rows.filter((row) => scope.includes(row.app_id));
      return {
        safe_mode: {
          global: await globalSafeMode(q, organizationId),
          app_environments: visible(await listActiveSafeModes(q, organizationId)),
        },
        // Slice 18i, step D: the Guard switches, global (null for the probe's Organization) and the Apps' own.
        guard: {
          global: await globalGuardSwitch(q, organizationId),
          apps: visible(await listAppGuardSwitches(q, organizationId)),
        },
      };
    });
    return c.json(read satisfies SwitchesResponse);
  });

  return routes;
}
