import {
  type AppGuardSwitchResponse,
  type GuardConfigKeyResponse,
  type GuardLevel,
  ID_PATTERNS,
  SetGuardSwitchRequestSchema,
} from "@antireverse/protocol";
import { Hono } from "hono";
import { audit, auditActor, reasonMissing } from "../audit.ts";
import { type AppEnv, actorLabel, requireKey, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import type { Signer } from "../signer.ts";
import { findApp } from "../stores/apps.ts";
import { setAppGuardLevel } from "../stores/guard-switch.ts";
import { validateJson } from "../validate.ts";

// Slice 18i, step D: the Guard kill switch (D-202 to D-204, D-209).
// - `GET /v1/guard-config-key` (public): the key that verifies the configuration the attestation challenge carries. It
//   verifies and signs nothing else (D-204): a key of its own purpose, `guard-config-key.json` beside the data directory.
// - `PUT /v1/apps/:appId/guard-switch` (admin key) `{ level }`, a reason in `X-Airverse-Reason` (D-209): sets the App's
//   own Guard level. A change writes one `guard.switch.update` entry in the Organization's chain (target the App, the
//   levels before and after in the summary); a request for the level in force writes none. A level the operator set is
//   the operator's to change (as D-210): a 409 `conflict`, reason `guard-switch-held-by-operator`, nothing written.
//   Another Organization's App, or an unknown one: 404. The operator's switches are in routes/ops.ts.

/** What an entry says of a level change. */
export function guardSummary(who: string, previous: GuardLevel, level: GuardLevel, changed: boolean): string {
  return changed
    ? `${who} set Guard from ${previous} to ${level}.`
    : `${who} set Guard to ${level} (it was ${previous} already).`;
}

export function guardSwitchRoutes(deps: {
  db: Db;
  guardConfigSigner: Signer;
  now?: (() => Date) | undefined;
}): Hono<AppEnv> {
  const { db, guardConfigSigner } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();

  // Public by design, like the Policy signing key: it verifies configurations and can sign nothing.
  routes.get("/v1/guard-config-key", (c) =>
    c.json({
      key_id: guardConfigSigner.keyId,
      algorithm: "Ed25519",
      public_key: guardConfigSigner.publicKey,
    } satisfies GuardConfigKeyResponse),
  );

  routes.put(
    "/v1/apps/:appId/guard-switch",
    requireKey(db, "admin"),
    requireStepUp(db),
    limitBody(),
    validateJson(SetGuardSwitchRequestSchema),
    async (c) => {
      const { organizationId, actor: who } = c.var.principal;
      const appId = c.req.param("appId");
      if (!ID_PATTERNS.app.test(appId)) return problem(c, "not-found");
      const missing = reasonMissing(c);
      if (missing !== null) return missing;
      const actor = auditActor(c);
      const { level } = c.req.valid("json");
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        // Another Organization's App is invisible to this transaction: "not found" like any other.
        if ((await findApp(q, appId)) === null) return null;
        const result = await setAppGuardLevel(
          q,
          { organizationId, appId },
          { level, at, reason: actor.reason as string, actor: who },
        );
        if (result.changed) {
          await audit(q, actor, {
            action: "guard.switch.update",
            target: { kind: "app", id: appId },
            appId,
            summary: guardSummary(actorLabel(who), result.previous, level, true),
            at,
          });
        }
        return result;
      });
      if (outcome === null) return problem(c, "not-found");
      if (outcome.held) return problem(c, "conflict", undefined, "guard-switch-held-by-operator");
      return c.json({ app_id: appId, guard_switch: outcome.state } satisfies AppGuardSwitchResponse);
    },
  );

  return routes;
}
