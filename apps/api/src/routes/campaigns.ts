import {
  CAMPAIGN_LIMITS,
  CAMPAIGN_MODEL_REPORT_LIMITS,
  CAMPAIGN_REPORT_LIMITS,
  type CampaignReportResponse,
  type CampaignResponse,
  type ConflictReason,
  CreateCampaignRequestSchema,
  campaignAccountsShown,
  campaignAuthorisationPhrase,
  campaignChecksSentence,
  campaignEngineKind,
  campaignNotice,
  campaignProductionPhrase,
  campaignReportLimits,
  campaignSentSentence,
  ID_PATTERNS,
  intensityRank,
  isPathExcluded,
  type ListCampaignFindingsResponse,
  type ListCampaignRequestsResponse,
  type ListCampaignsResponse,
  MODEL_FINDING_CLASSES,
  MODEL_PROVIDER_NAME,
  type ModelReportCounts,
  modelEngineTag,
  modelReportSummary,
  roeAccounts,
  STAND_IN_ENGINE,
  scanReportLimits,
  scanReportSummary,
  usdCentsUp,
  VERIFICATION_FILE_PATH,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, auditActor, reasonMissing, systemActor } from "../audit.ts";
import { type AppEnv, appAccess, appScope, type PrincipalOf, requireKey, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import { NO_MODEL_ENGINE } from "../campaign/model-engine.ts";
import type { CampaignService } from "../campaign/runner.ts";
import type { Db, Queryable } from "../db/db.ts";
import { problem } from "../problem.ts";
import { freshlyVerified } from "../prove/authorize.ts";
import {
  campaignControl,
  countCampaignRequestSenders,
  createdInLastDay,
  endCampaign,
  findCampaign,
  hasActiveCampaign,
  hasOwnershipRequest,
  insertCampaign,
  listCampaignFindings,
  listCampaignRequests,
  listCampaigns,
  requestStop,
} from "../stores/campaigns.ts";
import { currentVersion } from "../stores/rules-of-engagement.ts";
import { campaignSpend } from "../stores/spend.ts";
import { findTarget } from "../stores/targets.ts";
import { validateJson } from "../validate.ts";

// Pentest Campaigns (slice 15a, D-105), admin key only. A Campaign is launched against a Verified Target of the
// caller's Organization under the current signed Rules of Engagement, with a typed phrase, a staging declaration and
// a reason; it is queued, and the runner starts it once every start check passed again. Stopping one needs a reason
// and is final. Three engines (slices 15a, 15b and 52): every answer that shows a result carries the engine tag and
// the sentence that says what it is not.

const DAY_MS = 86_400_000;

const scopeOptions = (scope: string[] | null): { appIds?: string[] } => (scope === null ? {} : { appIds: scope });
/** How long a stop waits for the run to write its end before it answers anyway (the stop itself is already durable). */
const STOP_WAIT_MS = 10_000;

export function campaignRoutes(deps: {
  db: Db;
  campaigns: CampaignService;
  now?: (() => Date) | undefined;
}): Hono<AppEnv> {
  const { db, campaigns } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  const stepUp = requireStepUp(db);
  /** The engine of new Campaigns where the model engine is not selected (slice 52). */
  const otherEngine = campaigns.creates ?? STAND_IN_ENGINE;

  /**
   * Slice 26f3: whether the caller may act on a row tagged to `appId`. Everyone with an Organization-wide role may; a
   * Member only on a row of an App they have the grant for (`write` needs an admin grant). An untagged row does not
   * exist for a Member.
   */
  async function access(
    q: Queryable,
    principal: PrincipalOf<"admin">,
    appId: string | null,
    need: "read" | "write",
  ): Promise<"ok" | "hidden" | "forbidden"> {
    if (principal.role !== "member") return "ok";
    if (appId === null) return "hidden";
    return appAccess(q, principal, appId, need);
  }
  /** The Campaign if the caller may read it, else null (a 404). */
  async function readable(q: Queryable, principal: PrincipalOf<"admin">, id: string) {
    const campaign = await findCampaign(q, id);
    if (campaign === null) return null;
    return (await access(q, principal, campaign.app_id, "read")) === "ok" ? campaign : null;
  }

  routes.post("/v1/campaigns", admin, stepUp, limitBody(), validateJson(CreateCampaignRequestSchema), async (c) => {
    const missing = reasonMissing(c);
    if (missing !== null) return missing;
    const { organizationId } = c.var.principal;
    const body = c.req.valid("json");
    // Off unless the operator turned Campaigns on: nothing is read or written.
    if (!campaigns.enabled) return problem(c, "campaigns-disabled");
    // Slice 15b: a service that selected the model engine creates model Campaigns or none — never a stand-in's in
    // their place.
    const modelEngine = (campaigns.model ?? NO_MODEL_ENGINE).state();
    if (modelEngine.selected && (!modelEngine.on || modelEngine.model === null))
      return problem(c, "campaign-model-off");
    const engine = modelEngine.selected ? modelEngineTag(modelEngine.model as string) : otherEngine;
    // Slice 52: only the scanner reads a list. Another engine would leave it untested without a word.
    const endpoints = body.endpoints ?? [];
    if (endpoints.length > 0 && campaignEngineKind(engine) !== "scanner") {
      return problem(c, "validation", [
        { path: "endpoints", message: "The engine of this service takes no list of endpoints." },
      ]);
    }
    // Slice 55: and only the scanner signs in with test accounts.
    const accounts = body.accounts ?? [];
    if (accounts.length > 0 && (campaignEngineKind(engine) !== "scanner" || campaigns.hold === undefined)) {
      return problem(c, "validation", [
        { path: "accounts", message: "The engine of this service takes no test accounts." },
      ]);
    }
    // A model Campaign sends the target's responses to the model provider: the creator must agree (O-6). A stand-in
    // Campaign sends nothing anywhere, and the field means nothing there.
    if (modelEngine.selected && body.model_processing !== true) {
      return problem(c, "validation", [
        {
          path: "model_processing",
          message: `Agree that the target's responses are sent to ${MODEL_PROVIDER_NAME} (model ${engine.model}): model_processing must be true.`,
        },
      ]);
    }
    const actor = auditActor(c);
    const id = newId("cmp");

    const create = async (q: Queryable) => {
      const at = now();
      const control = await campaignControl(q, "");
      if (control.killed) return { refused: "campaigns-stopped" as const };
      if (control.suspended) return { refused: "campaigns-suspended" as const };
      const found = await findTarget(q, body.target_id);
      const targetAccess = found === null ? "hidden" : await access(q, c.var.principal, found.target.app_id, "write");
      // A target a Member cannot see is answered like one that does not exist.
      if (found === null || targetAccess === "hidden") {
        return { invalid: { path: "target_id", message: "Must be a target of the Organization." } };
      }
      if (targetAccess === "forbidden") return { forbidden: true as const };
      const { target } = found;
      if (body.confirm !== campaignAuthorisationPhrase(target.host)) {
        return {
          invalid: { path: "confirm", message: "Type the exact phrase: I authorise a test of <the target's host>." },
        };
      }
      // Slice 27: a production target needs the second phrase; the phrase means nothing for a staging one.
      if (body.staging === false) {
        if (body.production_confirm !== campaignProductionPhrase(target.host)) {
          return {
            invalid: {
              path: "production_confirm",
              message: "Type the exact phrase: I accept a test against production at <the target's host>.",
            },
          };
        }
      } else if (body.production_confirm !== undefined) {
        return { invalid: { path: "production_confirm", message: "Only with staging set to false." } };
      }
      const conflict = (reason: ConflictReason) => ({ conflict: reason });
      if (!freshlyVerified(target, at)) return conflict("campaign-target-not-verified");
      const current = await currentVersion(q);
      if (current === null) return conflict("campaign-no-rules");
      if (!current.scope.includes(target.id)) return conflict("campaign-target-out-of-scope");
      if (!(at.getTime() - Date.parse(current.signed_at) <= CAMPAIGN_LIMITS.roeMaxAgeDays * DAY_MS)) {
        return conflict("campaign-rules-too-old");
      }
      if (intensityRank(body.intensity) > intensityRank(current.intensity))
        return conflict("campaign-intensity-exceeds");
      if (accounts.length > 0 && roeAccounts(current) !== "allowed") return conflict("campaign-accounts-not-allowed");
      // A Target whose last successful check passed by the file has no DNS record that proves it: its Campaign would
      // start by fetching the ownership file, and Rules that exclude its path could not be met. A Target proven by
      // its DNS record needs no file (slice 50, D-372). The start decides again, by what is true then.
      if (target.method === "file" && isPathExcluded(VERIFICATION_FILE_PATH, current.exclusions)) {
        return conflict("campaign-verification-path-excluded");
      }
      if (await hasActiveCampaign(q)) return conflict("campaign-active");
      const created = await createdInLastDay(q, target.id, at);
      const waits: number[] = [];
      if (created.organization >= CAMPAIGN_LIMITS.createdPerOrganizationPerDay && created.oldestOrganization !== null) {
        waits.push(created.oldestOrganization.getTime() + DAY_MS - at.getTime());
      }
      if (created.target >= CAMPAIGN_LIMITS.createdPerTargetPerDay && created.oldestTarget !== null) {
        waits.push(created.oldestTarget.getTime() + DAY_MS - at.getTime());
      }
      if (waits.length > 0) return { retryAfterS: Math.max(1, Math.ceil(Math.max(...waits) / 1000)) };
      const campaign = await insertCampaign(q, {
        organizationId,
        id,
        targetId: target.id,
        host: target.host,
        roeId: current.id,
        roeSha256: current.content_sha256,
        intensity: body.intensity,
        engine,
        ...(modelEngine.selected ? { modelProcessing: true } : {}),
        appId: target.app_id,
        stagingDeclared: body.staging,
        createdBy: c.var.principal.actorId,
        createdAt: at,
        endpoints,
        // The names and headers, never a value: those are in the runner's memory (D-389).
        ...(accounts.length === 0 ? {} : { accounts: campaignAccountsShown(accounts) }),
      });
      await audit(q, actor, {
        action: "campaign.create",
        appId: campaign.app_id ?? undefined,
        target: { kind: "campaign", id: campaign.id },
        summary: `Queued a ${body.intensity} Campaign against the target ${target.id} under the Rules of Engagement ${current.id}. The creator declared the target a ${
          body.staging
            ? "staging system"
            : "production system and typed the second phrase to accept a test against production"
        } and typed the authorisation phrase. Engine: ${engine.name} ${engine.version}.${
          endpoints.length === 0
            ? ""
            : ` The creator listed ${endpoints.length} ${endpoints.length === 1 ? "endpoint" : "endpoints"} to test.`
        }${
          accounts.length === 0
            ? ""
            : ` The creator gave ${accounts.length} test ${accounts.length === 1 ? "account" : "accounts"} (${
                accounts.length === 1 ? "header" : "headers"
              } ${accounts.map((account) => account.header).join(" and ")}); the credentials are not stored.`
        }${
          modelEngine.selected
            ? ` The creator agreed that the target's responses are sent to ${MODEL_PROVIDER_NAME} (model ${engine.model}).`
            : ""
        }`,
        at,
      });
      return { campaign };
    };
    // The credentials are there before the Campaign is: the queue may take it the moment it is stored. A launch that
    // comes to nothing, or fails, leaves none.
    if (accounts.length > 0) campaigns.hold?.(id, accounts);
    let result: Awaited<ReturnType<typeof create>> | undefined;
    try {
      result = await db.tx({ organizationId }, create);
    } finally {
      if (accounts.length > 0 && (result === undefined || !("campaign" in result))) campaigns.release?.(id);
    }
    if ("forbidden" in result) return problem(c, "forbidden");
    if ("refused" in result) return problem(c, result.refused);
    if ("invalid" in result) return problem(c, "validation", [result.invalid]);
    if ("conflict" in result) return problem(c, "conflict", undefined, result.conflict);
    if ("retryAfterS" in result) {
      c.header("Retry-After", String(result.retryAfterS));
      return problem(c, "too-many-campaigns");
    }
    campaigns.wake();
    return c.json({ campaign: result.campaign } satisfies CampaignResponse, 202);
  });

  routes.get("/v1/campaigns", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const { list, control } = await db.tx({ organizationId }, async (q) => ({
      // A Member sees the Campaigns of their Apps only.
      list: await listCampaigns(q, CAMPAIGN_LIMITS.listed, scopeOptions(await appScope(q, c.var.principal))),
      control: await campaignControl(q, ""),
    }));
    const model = (campaigns.model ?? NO_MODEL_ENGINE).state();
    const engine = model.selected ? modelEngineTag(model.model ?? "unknown") : otherEngine;
    return c.json({
      campaigns: list,
      enabled: campaigns.enabled,
      blocked: control.killed ? "operator_kill" : control.suspended ? "organization_suspended" : null,
      notice: campaignNotice(engine),
      // The engine a new Campaign would run with, so that the form can name the model and its provider, or take a
      // list of endpoints. Absent for the stand-in.
      ...(campaignEngineKind(engine) === "stand-in" ? {} : { engine }),
      ...(model.selected ? { provider: MODEL_PROVIDER_NAME } : {}),
    } satisfies ListCampaignsResponse);
  });

  routes.get("/v1/campaigns/:id", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const id = c.req.param("id");
    const campaign = ID_PATTERNS.cmp.test(id)
      ? await db.tx({ organizationId }, (q) => readable(q, c.var.principal, id))
      : null;
    if (campaign === null) return problem(c, "not-found");
    return c.json({ campaign } satisfies CampaignResponse);
  });

  routes.get("/v1/campaigns/:id/requests", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const id = c.req.param("id");
    const requests = ID_PATTERNS.cmp.test(id)
      ? await db.tx({ organizationId }, async (q) =>
          (await readable(q, c.var.principal, id)) === null ? null : listCampaignRequests(q, id),
        )
      : null;
    if (requests === null) return problem(c, "not-found");
    return c.json({ requests } satisfies ListCampaignRequestsResponse);
  });

  routes.get("/v1/campaigns/:id/findings", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const id = c.req.param("id");
    const found = ID_PATTERNS.cmp.test(id)
      ? await db.tx({ organizationId }, async (q) => {
          const campaign = await readable(q, c.var.principal, id);
          return campaign === null ? null : { campaign, findings: await listCampaignFindings(q, id) };
        })
      : null;
    if (found === null) return problem(c, "not-found");
    return c.json({
      findings: found.findings,
      engine: found.campaign.engine,
      notice: found.campaign.notice,
    } satisfies ListCampaignFindingsResponse);
  });

  // The report: what ran, what it reported and what it did not run — never a statement that nothing is wrong.
  routes.get("/v1/campaigns/:id/report", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const id = c.req.param("id");
    const found = ID_PATTERNS.cmp.test(id)
      ? await db.tx({ organizationId }, async (q) => {
          const campaign = await readable(q, c.var.principal, id);
          return campaign === null
            ? null
            : {
                campaign,
                findings: await listCampaignFindings(q, id),
                senders: await countCampaignRequestSenders(q, id),
                spendMicro: await campaignSpend(q, id),
              };
        })
      : null;
    if (found === null) return problem(c, "not-found");
    const { campaign, findings, senders, spendMicro } = found;
    // A model Campaign's report counts by class and kind and says how many turns ran (slice 15b, step B). Like the
    // stand-in's, it never says that nothing is wrong.
    const kind = campaignEngineKind(campaign.engine);
    const isModel = kind === "model";
    const ended = campaign.status !== "queued" && campaign.status !== "running";
    const counts: ModelReportCounts = {
      turns: campaign.model_turns ?? 0,
      requests: senders,
      host_verified: findings.filter((finding) => finding.kind === "host-verified").length,
      ai_judged: findings.filter((finding) => finding.kind === "ai-judged").length,
      by_class: Object.fromEntries(
        MODEL_FINDING_CLASSES.map((name) => [name, findings.filter((finding) => finding.class === name).length]).filter(
          ([, n]) => (n as number) > 0,
        ),
      ),
      dropped: campaign.findings_dropped,
      // What its model calls cost, in whole cents rounded up: all a tenant is shown of the ledger — no micro-dollars,
      // no reservation, nothing of the operator's caps (step C review).
      ...(isModel ? { spend: { usd_cents: usdCentsUp(spendMicro) } } : {}),
    };
    return c.json({
      report: {
        campaign,
        engine: campaign.engine,
        notice: campaign.notice,
        summary: isModel
          ? ended
            ? modelReportSummary(counts, campaign.end_reason)
            : null
          : kind === "scanner" && campaign.coverage !== undefined
            ? scanReportSummary({
                coverage: campaign.coverage,
                findings: findings.length,
                sent: campaign.requests_sent,
              })
            : campaign.checks === null
              ? null
              : campaignChecksSentence(campaign.checks),
        checks: campaign.checks,
        findings,
        findings_dropped: campaign.findings_dropped,
        limits: campaignReportLimits(
          isModel
            ? CAMPAIGN_MODEL_REPORT_LIMITS
            : kind === "scanner"
              ? scanReportLimits(campaign.accounts?.length ?? 0)
              : CAMPAIGN_REPORT_LIMITS,
          campaign.staging_declared,
        ),
        ...(isModel ? { model: counts } : {}),
      },
    } satisfies CampaignReportResponse);
  });

  // The owner's kill switch for one Campaign. The stop is written first (the gate reads it before every request), then
  // the run in this process is aborted: its request in flight is cut and its engine terminated. A stop is final.
  routes.post("/v1/campaigns/:id/stop", admin, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const id = c.req.param("id");
    if (!ID_PATTERNS.cmp.test(id)) return problem(c, "not-found");
    const known = await db.tx({ organizationId }, async (q) => {
      const campaign = await findCampaign(q, id);
      return campaign === null
        ? null
        : { campaign, access: await access(q, c.var.principal, campaign.app_id, "write") };
    });
    if (known === null || known.access === "hidden") return problem(c, "not-found");
    if (known.access === "forbidden") return problem(c, "forbidden");
    const missing = reasonMissing(c);
    if (missing !== null) return missing;
    const actor = auditActor(c);

    const outcome = await db.tx({ organizationId }, async (q) => {
      const at = now();
      const campaign = await findCampaign(q, id);
      if (campaign === null) return "not-found" as const;
      // Slice 26j: asked again in the transaction that writes the stop.
      const still = await access(q, c.var.principal, campaign.app_id, "write");
      if (still !== "ok") return still === "hidden" ? ("not-found" as const) : ("forbidden" as const);
      if (campaign.status !== "queued" && campaign.status !== "running") return "ended" as const;
      // The durable request and its entry, once. A second stop of a Campaign that is still going writes neither
      // again; it cuts the run again, below.
      if (await requestStop(q, id, { actorId, reason: actor.reason ?? "", at })) {
        await audit(q, actor, {
          action: "campaign.stop",
          appId: campaign.app_id ?? undefined,
          target: { kind: "campaign", id },
          summary: `Stopped the Campaign while it was ${campaign.status}. A stop is final.`,
          at,
        });
      }
      // Not running yet: it ends here, and the runner will find it no longer queued.
      if (campaign.status === "queued") {
        await endCampaign(q, id, { reason: "owner_stop", started: false, checks: null, at });
      }
      return campaign.status;
    });
    if (outcome === "not-found" || outcome === "forbidden") return problem(c, outcome);
    if (outcome === "ended") return problem(c, "conflict", undefined, "campaign-ended");
    // The run in this process, whether it is still in its start checks or sending: cut now (again, if asked again).
    await Promise.race([
      campaigns.abort(id, "owner_stop"),
      new Promise<void>((resolve) => setTimeout(resolve, STOP_WAIT_MS).unref()),
    ]);
    // Still running in the database, and no run in this process that could end it (its end could not be written, or
    // another process left it): the stop writes the end itself.
    const campaign = await db.tx({ organizationId }, async (q) => {
      const current = await findCampaign(q, id);
      if (current === null || current.status !== "running" || campaigns.isActive(id)) return current;
      const at = now();
      if (await endCampaign(q, id, { reason: "owner_stop", started: true, checks: null, at })) {
        await audit(q, systemActor(organizationId), {
          action: "campaign.end",
          appId: current.app_id ?? undefined,
          target: { kind: "campaign", id },
          summary: `The Campaign ended: stopped (owner_stop); ${campaignSentSentence(
            current.requests_sent,
            await hasOwnershipRequest(q, id),
          )}, ${current.requests_refused} refused. Its run was no longer active; the stop wrote its end.`,
          at,
        });
      }
      return findCampaign(q, id);
    });
    if (campaign === null) return problem(c, "not-found");
    return c.json({ campaign } satisfies CampaignResponse);
  });

  return routes;
}
