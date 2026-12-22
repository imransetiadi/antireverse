import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import {
  type AppGuardSwitchResponse,
  type AppSafeModeResponse,
  ID_PATTERNS,
  type ListOpsAuditResponse,
  OpsAuditQuerySchema,
  type OpsGuardState,
  OpsGuardSwitchRequestSchema,
  type OpsSafeModeState,
  ProveOperatorRequestSchema,
  type ProveOperatorState,
  spendMonth,
} from "@antireverse/protocol";
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { audit, operatorActor, requestIdOf } from "../audit.ts";
import type { AppEnv } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import { NO_MODEL_ENGINE } from "../campaign/model-engine.ts";
import type { CampaignService } from "../campaign/runner.ts";
import type { Db, Queryable } from "../db/db.ts";
import type { Logger } from "../log.ts";
import { listOpsAudit, opsAudit, verifyOpsAudit } from "../ops-audit.ts";
import { problem } from "../problem.ts";
import type { SloService } from "../slo/service.ts";
import { operatorState, setKillSwitch, setSuspension } from "../stores/campaigns.ts";
import { globalGuardSwitch, setAppGuardLevel, setGlobalGuardLevel } from "../stores/guard-switch.ts";
import { appOrganization, disableGlobalSafeMode, enableGlobalSafeMode, globalSafeMode } from "../stores/safe-mode.ts";
import { recentModelEvents, setModelSwitch, setModelTrip, spendOperatorState } from "../stores/spend.ts";
import { addFanout, failedFanoutTargets, type OpsFanout, pendingFanouts } from "../switches/fanout.ts";
import { validateJson, validateQuery } from "../validate.ts";
import { guardSummary } from "./guard-switch.ts";
import { safeModeScopeOf, switchAppSafeMode } from "./safe-mode.ts";

// Slice 18d: the operator routes. `GET /v1/ops/slo` (JSON, `SloReportSchema`) and `GET /metrics` (Prometheus text) take
// the operator token of `AR_OPS_TOKEN` only, as `Authorization: Bearer <token>`, compared in constant time over
// SHA-256 digests (no length leak). Without the token configured they answer 404, as if they did not exist. Tenant keys
// are not tokens: they get the 401 of any wrong token. Not audited as tenant actions, not counted in SLO-07.
//
// Slice 15a: the operator's switches of Pentest Campaigns, behind the same token.
// - `GET /v1/ops/prove`: the state (`ProveOperatorStateSchema`).
// - `POST /v1/ops/prove/kill`: the global kill switch. Durable; every queued or running Campaign is ended at once
//   (the request in flight is cut, the engine terminated) and none can be created or started until re-enabled.
// - `POST /v1/ops/prove/enable`: lifts the kill switch. Nothing that was stopped runs again.
// - `POST /v1/ops/prove/organizations/:id/suspend` and `…/resume`: the same for one Organization.
// - `POST /v1/ops/prove/model/disable` and `…/model/enable` (slice 15b, step C): the model switch. Durable. While it
//   is set no model call is reserved, so none starts; every running model Campaign is cut at once and ends as
//   `operator_kill`; stand-in Campaigns are untouched. Both directions are recorded with the switch (when, why) and
//   in the log; a Campaign it ended gets the operator's entry in its Organization's audit chain.
// Each takes `{ reason }`. A kill or a suspension writes one operator entry into the audit chain of each Organization
// it affects; lifting the global switch affects no Organization.
//
// Slice 18i, step A (D-205): the operator chain. Every one of these switches also writes one entry, both ways, into
// the operator chain (`src/ops-audit.ts`), in the switch's own transaction, with the reason — lifting the kill switch
// and throwing it with nothing running included. Every accepted request writes one, also one that changes nothing
// (the operator acted); a refused one (no reason, wrong token, unknown Organization) writes none.
// - `GET /v1/ops/audit`: the chain, newest first (`cursor`, `limit`), `ListOpsAuditResponseSchema`.
// - `GET /v1/ops/audit/verify`: the chain recomputed up to its head, `OpsAuditVerifyResponseSchema`.
//
// Slice 18i, step B (D-199): the operator's App safe mode.
// - `POST /v1/ops/safe-mode/apps/:appId/environments/:environment/enable` and `…/disable`, `{ reason }`: as the
//   admin key's switch (routes/safe-mode.ts), for any Organization's App. One operator-chain entry per accepted
//   request; one entry in the App's Organization's chain, the operator as actor, when the state changed. An unknown
//   App or Environment: 404, nothing written. Answers `AppSafeModeResponseSchema`.
//
// Slice 18i, step C (D-199 to D-201, D-205): global safe mode, the operator's only.
// - `POST /v1/ops/safe-mode/enable` and `…/disable`, `{ reason }`: every App Environment of every Organization in safe
//   mode, the probe's Organization excepted (D-201); lifting leaves every App safe mode as it is. In one transaction:
//   the switch, its operator-chain entry (every accepted request, also one that changes nothing) and, when the state
//   changed, a fan-out naming every affected Organization. After the commit the fan-out writes one
//   `platform.safe_mode.*` entry, the operator as actor, in each affected Organization's chain (`switches/fanout.ts`).
// - `GET /v1/ops/safe-mode`: the state and the fan-outs still pending. Both answer `OpsSafeModeStateSchema`.
//
// Slice 18i, step D (D-202, D-203, D-205, D-209): the Guard kill switch, `{ level, reason }`.
// - `POST /v1/ops/guard/apps/:appId`: one App's own level, for any Organization's App. The operator holds a level it
//   set (the admin key cannot change it, as D-210). One operator-chain entry per accepted request; one
//   `guard.switch.update` entry in the App's Organization's chain, the operator as actor, when the level changed. An
//   unknown App: 404, nothing written. Answers `AppGuardSwitchResponseSchema`.
// - `POST /v1/ops/guard`: the global level, every Organization's Apps but the probe's (as D-201); an App's effective
//   level is the stricter of its own and this. As global safe mode: the switch, its operator-chain entry and, on a
//   change, a fan-out of one `platform.guard.update` entry to every affected Organization's chain.
// - `GET /v1/ops/guard`: the global level and the fan-outs pending. Both answer `OpsGuardStateSchema`.

const BEARER = /^Bearer (\S+)$/i;

const digest = (text: string): Buffer => createHash("sha256").update(text, "utf8").digest();

/** The operator-chain targets of the service-wide Campaign switches, and of global safe mode. */
const CAMPAIGNS = { kind: "platform", id: "campaigns" } as const;
const SAFE_MODE = { kind: "platform", id: "safe_mode" } as const;
const GUARD = { kind: "platform", id: "guard" } as const;
const CAMPAIGN_MODEL = { kind: "platform", id: "campaign_model" } as const;

export function opsRoutes(deps: {
  slo?: SloService | undefined;
  token?: string | undefined;
  /** Slice 15a: the database and the Campaign runner of the operator's switches. Without them those routes are 404. */
  prove?:
    | {
        db: Db;
        campaigns: CampaignService;
        now?: (() => Date) | undefined;
        logger?: Logger | undefined;
        /** Slice 18i, step C: told after a global switch committed, to write the Organizations' entries. */
        fanout?: Pick<OpsFanout, "kick"> | undefined;
      }
    | undefined;
}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const { slo, prove } = deps;
  const expected = deps.token === undefined ? undefined : digest(deps.token);

  const guarded = (available: boolean) =>
    createMiddleware(async (c, next) => {
      if (expected === undefined || !available) return problem(c, "not-found");
      const presented = BEARER.exec(c.req.header("authorization") ?? "")?.[1];
      if (presented === undefined || !timingSafeEqual(digest(presented), expected)) return problem(c, "unauthorized");
      await next();
    });
  const guard = guarded(slo !== undefined);
  const proveGuard = guarded(prove !== undefined);

  if (prove !== undefined) {
    const { db, campaigns } = prove;
    const now = prove.now ?? (() => new Date());
    const modelSpend = async (): Promise<Pick<ProveOperatorState, "model_spend">> => {
      const engine = campaigns.model ?? NO_MODEL_ENGINE;
      // Shown where the service selected the model engine — whatever else is missing.
      if (!engine.state().selected) return {};
      const month = spendMonth(now());
      const [spend, config] = [await db.tx("none", (q) => spendOperatorState(q, month)), engine.spend()];
      return {
        model_spend: {
          // The caps as the database holds them: what the ledger enforces.
          lifetime_micro_usd: spend.lifetimeMicro,
          lifetime_cap_micro_usd: spend.lifetimeCapMicro,
          month,
          month_micro_usd: spend.monthMicro,
          unsettled_micro_usd: spend.unsettledMicro,
          month_cap_micro_usd: spend.monthCapMicro,
          campaign_cap_micro_usd: spend.campaignCapMicro,
          price_as_of: config.price?.as_of ?? null,
          alert_level: spend.alertLevel,
          model_disabled: spend.modelDisabled,
          model_disabled_at: spend.modelDisabledAt,
          organizations: spend.organizations,
          events: await db.tx("none", (q) => recentModelEvents(q)),
        },
      };
    };
    const state = async (stopped: number): Promise<ProveOperatorState> => ({
      ...(await modelSpend()),
      enabled: campaigns.enabled,
      ...(await db.tx("none", (q) => operatorState(q))),
      active: await campaigns.activeCount(),
      engine_children: {
        state: campaigns.sandbox?.state ?? "not_tested",
        sandboxed: campaigns.sandbox?.sandboxed ?? false,
        reason: campaigns.sandbox === undefined ? "not_tested" : campaigns.sandbox.reason,
      },
      model_engine: (campaigns.model ?? NO_MODEL_ENGINE).state(),
      stopped,
    });
    const body = validateJson(ProveOperatorRequestSchema);

    routes.get("/v1/ops/audit", proveGuard, validateQuery(OpsAuditQuerySchema), async (c) => {
      const query = c.req.valid("query");
      // One more than asked: its presence says that another page follows.
      const page = await db.tx("none", (q) => listOpsAudit(q, query.cursor, query.limit + 1));
      const entries = page.slice(0, query.limit);
      const last = entries.at(-1);
      const nextCursor = page.length > query.limit && last !== undefined ? String(last.seq) : null;
      return c.json({ entries, next_cursor: nextCursor } satisfies ListOpsAuditResponse);
    });

    routes.get("/v1/ops/audit/verify", proveGuard, async (c) => c.json(await verifyOpsAudit(db, now())));

    routes.get("/v1/ops/prove", proveGuard, async (c) => c.json(await state(0)));

    routes.post("/v1/ops/prove/kill", proveGuard, limitBody(), body, async (c) => {
      const { reason } = c.req.valid("json");
      const at = now();
      // The durable switch first: from here on the gate refuses every probe and nothing new starts.
      await db.tx("none", async (q) => {
        const changed = await setKillSwitch(q, true, at, reason);
        await opsAudit(q, {
          action: "prove.kill",
          target: CAMPAIGNS,
          reason,
          summary: `The operator threw the Campaign kill switch: every queued or running Campaign ends; none starts${changed ? "" : " (it was thrown already)"}.`,
          requestId: requestIdOf(c),
          at,
        });
      });
      const stopped = await campaigns.operatorStop({
        reason: "operator_kill",
        requestId: randomUUID(),
        operatorReason: reason,
      });
      prove.logger?.warn(`campaigns killed by the operator stopped=${stopped}`);
      return c.json(await state(stopped));
    });

    routes.post("/v1/ops/prove/enable", proveGuard, limitBody(), body, async (c) => {
      const { reason } = c.req.valid("json");
      const at = now();
      await db.tx("none", async (q) => {
        const changed = await setKillSwitch(q, false, at, reason);
        await opsAudit(q, {
          action: "prove.enable",
          target: CAMPAIGNS,
          reason,
          summary: `The operator lifted the Campaign kill switch: new Campaigns can start${changed ? "" : " (it was lifted already)"}.`,
          requestId: requestIdOf(c),
          at,
        });
      });
      prove.logger?.warn("campaigns re-enabled by the operator");
      campaigns.wake();
      return c.json(await state(0));
    });

    routes.post("/v1/ops/prove/model/disable", proveGuard, limitBody(), body, async (c) => {
      const { reason } = c.req.valid("json");
      const at = now();
      // The durable switch first: from here on the ledger reserves nothing, so no model call starts.
      await db.tx("none", async (q) => {
        const changed = await setModelSwitch(q, true, at, reason);
        await opsAudit(q, {
          action: "prove.model.disable",
          target: CAMPAIGN_MODEL,
          reason,
          summary: `The operator disabled Campaign model spending${changed ? "" : " (it was disabled already)"}.`,
          requestId: requestIdOf(c),
          at,
        });
      });
      campaigns.model?.setDisabled(true);
      const stopped = (await campaigns.stopModel?.({ requestId: randomUUID(), operatorReason: reason })) ?? 0;
      prove.logger?.warn(`campaign model spending disabled by the operator stopped=${stopped}`);
      return c.json(await state(stopped));
    });

    routes.post("/v1/ops/prove/model/enable", proveGuard, limitBody(), body, async (c) => {
      const { reason } = c.req.valid("json");
      const at = now();
      await db.tx("none", async (q) => {
        const changed = await setModelSwitch(q, false, at, reason);
        await opsAudit(q, {
          action: "prove.model.enable",
          target: CAMPAIGN_MODEL,
          reason,
          summary: `The operator enabled Campaign model spending${changed ? "" : " (it was enabled already)"}.`,
          requestId: requestIdOf(c),
          at,
        });
      });
      campaigns.model?.setDisabled(false);
      prove.logger?.warn("campaign model spending enabled by the operator");
      campaigns.wake();
      return c.json(await state(0));
    });

    // The anomaly trip is cleared deliberately, with a reason. The engine of THIS process stays off (its broker
    // refuses for good): the API is restarted afterwards, and starts with the engine on only if the trip is clear.
    routes.post("/v1/ops/prove/model/clear-anomaly", proveGuard, limitBody(), body, async (c) => {
      const { reason } = c.req.valid("json");
      const at = now();
      await db.tx("none", async (q) => {
        const changed = await setModelTrip(q, false, at, reason);
        await opsAudit(q, {
          action: "prove.model.clear_anomaly",
          target: CAMPAIGN_MODEL,
          reason,
          summary: `The operator cleared the model spend anomaly trip${changed ? "" : " (none was set)"}.`,
          requestId: requestIdOf(c),
          at,
        });
      });
      prove.logger?.warn(
        "campaign model spend anomaly cleared by the operator: restart the API to run the model engine",
      );
      return c.json(await state(0));
    });

    const suspension = (suspended: boolean) =>
      routes.post(
        `/v1/ops/prove/organizations/:id/${suspended ? "suspend" : "resume"}`,
        proveGuard,
        limitBody(),
        body,
        async (c) => {
          const organizationId = c.req.param("id");
          const { reason } = c.req.valid("json");
          if (!ID_PATTERNS.org.test(organizationId)) return problem(c, "not-found");
          const requestId = randomUUID();
          const at = now();
          // The switch and its operator-chain entry in one transaction, scoped to the Organization so that it can
          // tell whether the Organization exists: an unknown one gets no entry.
          const outcome = await db.tx({ organizationId }, async (q) => {
            const changed = await setSuspension(q, organizationId, suspended, at, reason);
            if (!changed) {
              // Nothing changed: either it was so already, or there is no such Organization.
              const { suspended: list } = await operatorState(q);
              if (suspended !== list.some((entry) => entry.organization_id === organizationId)) return "not-found";
              const known = await q.query("SELECT 1 FROM organizations WHERE id = $1", [organizationId]);
              // Resuming an unknown Organization answers as before (200, nothing to resume); it records nothing.
              if (known.rows.length === 0) return "unchanged";
            }
            await opsAudit(q, {
              action: suspended ? "prove.organization.suspend" : "prove.organization.resume",
              target: { kind: "organization", id: organizationId },
              organizationId,
              reason,
              summary: `${
                suspended
                  ? "The operator suspended this Organization's Campaigns"
                  : "The operator lifted the suspension of this Organization's Campaigns"
              }${changed ? "" : " (it was so already)"}.`,
              requestId: requestIdOf(c),
              at,
            });
            return changed ? "changed" : "unchanged";
          });
          if (outcome === "not-found") return problem(c, "not-found");
          const changed = outcome === "changed";
          let stopped = 0;
          if (changed) {
            // First, with nothing awaited since the suspension was committed: the runner aborts this Organization's
            // Campaigns (it does so before its own first await) — as the kill route does. Its entries and its count
            // are awaited below.
            const stopping = suspended
              ? campaigns.operatorStop({
                  reason: "organization_suspended",
                  organizationId,
                  requestId,
                  operatorReason: reason,
                })
              : null;
            // Awaited below; if the entry cannot be written first, the stop's own failure is not left unhandled.
            stopping?.catch(() => {});
            // One entry in the Organization's own chain, whether or not it has a Campaign now.
            await db.tx({ organizationId }, (q) =>
              audit(q, operatorActor(organizationId, requestId, reason), {
                action: suspended ? "campaign.operator_suspend" : "campaign.operator_resume",
                target: { kind: "organization", id: organizationId },
                summary: suspended
                  ? "The operator suspended this Organization's Campaigns: none can be created or started."
                  : "The operator lifted the suspension of this Organization's Campaigns.",
                at,
              }),
            );
            if (stopping !== null) stopped = await stopping;
            else campaigns.wake();
          } else {
            // Suspended already, and asked for again: the stop is run again. If an earlier one failed half-way, a
            // Campaign may still be open or lack the operator's entry; a stop with nothing left to do answers 0.
            if (suspended) {
              stopped = await campaigns.operatorStop({
                reason: "organization_suspended",
                organizationId,
                requestId,
                operatorReason: reason,
              });
            }
          }
          return c.json(await state(stopped));
        },
      );
    suspension(true);
    suspension(false);

    const safeMode = (on: boolean) =>
      routes.post(
        `/v1/ops/safe-mode/apps/:appId/environments/:environment/${on ? "enable" : "disable"}`,
        proveGuard,
        limitBody(),
        body,
        async (c) => {
          const { reason } = c.req.valid("json");
          const appId = c.req.param("appId");
          const known = safeModeScopeOf("", appId, c.req.param("environment"));
          if (known === null) return problem(c, "not-found");
          const organizationId = await db.tx("none", (q) => appOrganization(q, appId));
          if (organizationId === null) return problem(c, "not-found");
          const scope = { ...known, organizationId };
          const requestId = requestIdOf(c);
          const at = now();
          const outcome = await db.tx({ organizationId }, async (q) => {
            const result = await switchAppSafeMode(q, scope, { on, at, reason, actor: { kind: "operator" } });
            if (result.changed) {
              await audit(q, operatorActor(organizationId, requestId, reason), {
                action: on ? "app.safe_mode.enable" : "app.safe_mode.disable",
                target: { kind: "app", id: appId },
                appId,
                summary: `The operator: ${result.summary}`,
                at,
              });
            }
            await opsAudit(q, {
              action: on ? "app.safe_mode.enable" : "app.safe_mode.disable",
              target: { kind: "app", id: `${appId}/${scope.environment}` },
              organizationId,
              appId,
              reason,
              summary: result.summary,
              requestId,
              at,
            });
            return result;
          });
          prove.logger?.warn(`app safe mode ${on ? "thrown" : "lifted"} by the operator changed=${outcome.changed}`);
          return c.json({
            app_id: appId,
            environment: scope.environment,
            safe_mode: outcome.state,
          } satisfies AppSafeModeResponse);
        },
      );
    safeMode(true);
    safeMode(false);

    const globalState = async (q: Queryable): Promise<OpsSafeModeState> => ({
      safe_mode: await globalSafeMode(q, null),
      fanout_pending: await pendingFanouts(q),
      fanout_failures: await failedFanoutTargets(q),
    });

    routes.get("/v1/ops/safe-mode", proveGuard, async (c) => c.json(await db.tx("none", globalState)));

    const globalSwitch = (on: boolean) =>
      routes.post(`/v1/ops/safe-mode/${on ? "enable" : "disable"}`, proveGuard, limitBody(), body, async (c) => {
        const { reason } = c.req.valid("json");
        const requestId = requestIdOf(c);
        const at = now();
        const outcome = await db.tx("none", async (q) => {
          let changed: boolean;
          let summary: string;
          if (on) {
            const thrown = await enableGlobalSafeMode(q, { at, reason });
            changed = thrown.changed;
            summary = changed
              ? `The operator put every App Environment of every Organization in safe mode, from ${thrown.state.since}: every Rule and Virtual patch only observes; Containments still block.`
              : `The operator put every App Environment in safe mode (it was in global safe mode already, since ${thrown.state.since}).`;
          } else {
            const lifted = await disableGlobalSafeMode(q, { at, reason });
            changed = lifted !== null;
            summary =
              lifted === null
                ? "The operator lifted global safe mode (it was not in global safe mode)."
                : `The operator lifted global safe mode, in force since ${lifted.since}: every App Environment not in its own safe mode serves its stored modes again.`;
          }
          await opsAudit(q, {
            action: on ? "platform.safe_mode.enable" : "platform.safe_mode.disable",
            target: SAFE_MODE,
            reason,
            summary,
            requestId,
            at,
          });
          if (changed) {
            await addFanout(q, {
              action: on ? "platform.safe_mode.enable" : "platform.safe_mode.disable",
              at,
              reason,
              summary,
              requestId,
            });
          }
          return { changed, state: await globalState(q) };
        });
        prove.logger?.warn(`global safe mode ${on ? "thrown" : "lifted"} by the operator changed=${outcome.changed}`);
        if (outcome.changed) prove.fanout?.kick();
        return c.json(outcome.state);
      });
    globalSwitch(true);
    globalSwitch(false);

    const guardBody = validateJson(OpsGuardSwitchRequestSchema);

    routes.post("/v1/ops/guard/apps/:appId", proveGuard, limitBody(), guardBody, async (c) => {
      const { level, reason } = c.req.valid("json");
      const appId = c.req.param("appId");
      if (!ID_PATTERNS.app.test(appId)) return problem(c, "not-found");
      const organizationId = await db.tx("none", (q) => appOrganization(q, appId));
      if (organizationId === null) return problem(c, "not-found");
      const requestId = requestIdOf(c);
      const at = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        const result = await setAppGuardLevel(
          q,
          { organizationId, appId },
          { level, at, reason, actor: { kind: "operator" } },
        );
        const summary = result.tookOver
          ? `The operator took over Guard ${level} of App ${appId}, in force since ${result.state?.since}: from now on only the operator can change it.`
          : guardSummary("The operator", result.previous, level, result.changed);
        if (result.changed) {
          await audit(q, operatorActor(organizationId, requestId, reason), {
            action: "guard.switch.update",
            target: { kind: "app", id: appId },
            appId,
            summary,
            at,
          });
        }
        await opsAudit(q, {
          action: "guard.switch.update",
          target: { kind: "app", id: appId },
          organizationId,
          appId,
          reason,
          summary,
          requestId,
          at,
        });
        return result;
      });
      prove.logger?.warn(`app guard level set by the operator level=${level} changed=${outcome.changed}`);
      return c.json({ app_id: appId, guard_switch: outcome.state } satisfies AppGuardSwitchResponse);
    });

    const guardState = async (q: Queryable): Promise<OpsGuardState> => ({
      guard: await globalGuardSwitch(q, null),
      fanout_pending: await pendingFanouts(q),
      fanout_failures: await failedFanoutTargets(q),
    });

    routes.get("/v1/ops/guard", proveGuard, async (c) => c.json(await db.tx("none", guardState)));

    routes.post("/v1/ops/guard", proveGuard, limitBody(), guardBody, async (c) => {
      const { level, reason } = c.req.valid("json");
      const requestId = requestIdOf(c);
      const at = now();
      const outcome = await db.tx("none", async (q) => {
        const set = await setGlobalGuardLevel(q, { level, at, reason });
        const summary = `${guardSummary("The operator", set.previous, level, set.changed).slice(0, -1)} for every App of every Organization.`;
        await opsAudit(q, { action: "platform.guard.update", target: GUARD, reason, summary, requestId, at });
        if (set.changed) {
          await addFanout(q, { action: "platform.guard.update", at, reason, summary, requestId });
        }
        return { changed: set.changed, state: await guardState(q) };
      });
      prove.logger?.warn(`global guard level set by the operator level=${level} changed=${outcome.changed}`);
      if (outcome.changed) prove.fanout?.kick();
      return c.json(outcome.state);
    });
  }

  routes.get("/v1/ops/slo", guard, async (c) => c.json(await (slo as SloService).report()));
  routes.get("/metrics", guard, async (c) =>
    c.body(await (slo as SloService).metrics(), 200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" }),
  );
  return routes;
}
