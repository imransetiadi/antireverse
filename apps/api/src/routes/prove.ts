import {
  AuthorizeRequestSchema,
  type AuthorizeResult,
  CreateTargetRequestSchema,
  type CurrentRulesOfEngagementResponse,
  ID_PATTERNS,
  type ListRulesOfEngagementResponse,
  type ListTargetsResponse,
  type ProblemError,
  type RulesOfEngagementContent,
  type RulesOfEngagementResponse,
  roeAccounts,
  roeQueries,
  SignRulesOfEngagementRequestSchema,
  TARGET_LIMITS,
  type Target,
  type TargetResponse,
  type VerifyTargetResponse,
  verificationInstructions,
} from "@antireverse/protocol";
import { generateVerificationToken, newId, rulesOfEngagementSha256 } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, auditActor, reasonMissing } from "../audit.ts";
import { type AppEnv, appAccess, appScope, type PrincipalOf, requireKey } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db, Queryable } from "../db/db.ts";
import { problem } from "../problem.ts";
import { evaluateAuthorization, freshlyVerified } from "../prove/authorize.ts";
import { type ProveNetwork, runCheck } from "../prove/deps.ts";
import { lockOrganization } from "../stores/alert-channels.ts";
import { findApp } from "../stores/apps.ts";
import { currentVersion, insertVersion, listVersions } from "../stores/rules-of-engagement.ts";
import {
  countTargets,
  deleteTarget,
  findTarget,
  hostTaken,
  insertTarget,
  listTargets,
  recordCheck,
  takeVerifyAttempt,
} from "../stores/targets.ts";
import { validateJson } from "../validate.ts";

// Prove (slice 14, D-069), for admins only: Verified Targets (add, list, show with the token, delete, verify),
// signed Rules of Engagement versions (list, current, sign) and the dry authorization check. Tenancy is row-level
// security: another Organization's target or version is a 404 like one that does not exist. No route logs a token.

/** SQL state of a unique violation: the same host added twice at once. */
const UNIQUE_VIOLATION = "23505";

/** Body of the dry check: the protocol request, `at` optional (default now). */
const DryAuthorizeRequestSchema = AuthorizeRequestSchema.partial({ at: true });

const NOT_SIGNABLE = "Must be a target of this Organization, verified within the last 26 hours.";

export function proveRoutes(deps: { db: Db; network: ProveNetwork; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db, network } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");

  // --- Targets -------------------------------------------------------------------------------------------

  /**
   * Slice 26f3: whether the caller may act on this target. Everyone with an Organization-wide role may; a Member only
   * on a target tagged to an App they administer (an untagged one does not exist for them; a viewer grant is refused).
   * Reading a single target shows its verification token, so it needs the same grant as changing it.
   */
  async function targetAccess(
    q: Queryable,
    principal: PrincipalOf<"admin">,
    target: { app_id: string | null },
  ): Promise<"ok" | "hidden" | "forbidden"> {
    if (principal.role !== "member") return "ok";
    if (target.app_id === null) return "hidden";
    return appAccess(q, principal, target.app_id, "write");
  }

  routes.get("/v1/targets", admin, async (c) => {
    const { organizationId } = c.var.principal;
    // A Member sees the targets of their Apps only, never the Organization's own.
    const targets = await db.tx({ organizationId }, async (q) => {
      const scope = await appScope(q, c.var.principal);
      return listTargets(q, scope === null ? {} : { appIds: scope });
    });
    return c.json({ targets } satisfies ListTargetsResponse);
  });

  routes.post("/v1/targets", admin, limitBody(), validateJson(CreateTargetRequestSchema), async (c) => {
    const { organizationId } = c.var.principal;
    const { host, app_id: appId } = c.req.valid("json");
    const token = generateVerificationToken();
    const actor = auditActor(c);
    // A target can be tagged to an App of the Organization; a Member adds only tagged ones, for an App they administer.
    if (c.var.principal.role === "member" && appId === undefined) return problem(c, "forbidden");
    let result: Target | "not-found" | "forbidden" | "target-duplicate" | "target-unavailable" | "target-limit";
    try {
      result = await db.tx({ organizationId }, async (q) => {
        if (appId !== undefined) {
          const access =
            (await findApp(q, appId)) === null ? "hidden" : await appAccess(q, c.var.principal, appId, "write");
          if (access !== "ok") return access === "hidden" ? "not-found" : "forbidden";
        }
        // Serialises additions per Organization, so that the limit holds under concurrent requests.
        await lockOrganization(q, organizationId);
        const taken = await hostTaken(q, host);
        if (taken !== null) {
          // Slice 26j: a Member is not told that a target they cannot see holds the host, only that it cannot be added.
          const scope = await appScope(q, c.var.principal);
          return scope === null || (taken.app_id !== null && scope.includes(taken.app_id))
            ? "target-duplicate"
            : "target-unavailable";
        }
        if ((await countTargets(q)) >= TARGET_LIMITS.targetsPerOrganization) return "target-limit";
        const created = await insertTarget(q, {
          organizationId,
          id: newId("tgt"),
          host,
          token,
          createdAt: now(),
          appId: appId ?? null,
        });
        // The verification token stays out of the entry.
        await audit(q, actor, {
          action: "target.create",
          appId,
          target: { kind: "target", id: created.id },
          summary: `Added the target ${host}, pending verification.`,
          at: now(),
        });
        return created;
      });
    } catch (error) {
      if ((error as { code?: unknown }).code !== UNIQUE_VIOLATION) throw error;
      result = c.var.principal.role === "member" ? "target-unavailable" : "target-duplicate";
    }
    if (result === "not-found" || result === "forbidden") return problem(c, result);
    if (typeof result === "string") return problem(c, "conflict", undefined, result);
    return c.json(
      { target: result, verification: verificationInstructions(host, token) } satisfies TargetResponse,
      201,
    );
  });

  routes.get("/v1/targets/:targetId", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const targetId = c.req.param("targetId");
    const found = ID_PATTERNS.tgt.test(targetId)
      ? await db.tx({ organizationId }, async (q) => {
          const target = await findTarget(q, targetId);
          return target === null ? null : { target, access: await targetAccess(q, c.var.principal, target.target) };
        })
      : null;
    if (found === null || found.access === "hidden") return problem(c, "not-found");
    if (found.access === "forbidden") return problem(c, "forbidden");
    return c.json({
      target: found.target.target,
      verification: verificationInstructions(found.target.target.host, found.target.token),
    } satisfies TargetResponse);
  });

  // A target in the scope of the current version cannot be deleted: sign a new version without it first.
  routes.delete("/v1/targets/:targetId", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const targetId = c.req.param("targetId");
    if (!ID_PATTERNS.tgt.test(targetId)) return problem(c, "not-found");
    // Slice 18a: deleting a target needs a reason.
    const missing = reasonMissing(c);
    if (missing !== null) return missing;
    const actor = auditActor(c);
    const outcome = await db.tx({ organizationId }, async (q) => {
      // The same lock as signing: a version signed meanwhile is seen here, and a delete is seen by signing.
      await lockOrganization(q, organizationId);
      const found = await findTarget(q, targetId);
      if (found === null) return "not-found" as const;
      const access = await targetAccess(q, c.var.principal, found.target);
      if (access !== "ok") return access === "hidden" ? ("not-found" as const) : ("forbidden" as const);
      if ((await currentVersion(q))?.scope.includes(targetId) === true) return "target-in-scope" as const;
      await deleteTarget(q, targetId);
      await audit(q, actor, {
        action: "target.delete",
        appId: found.target.app_id ?? undefined,
        target: { kind: "target", id: targetId },
        summary: `Deleted the target ${found.target.host} (${found.target.status}).`,
        at: now(),
      });
      return "deleted" as const;
    });
    if (outcome === "not-found") return problem(c, "not-found");
    if (outcome === "forbidden") return problem(c, "forbidden");
    if (outcome !== "deleted") return problem(c, "conflict", undefined, outcome);
    return c.body(null, 204);
  });

  // DNS first, then the file. The attempt is counted before the check (10 per host and 60 per Organization per hour,
  // kept across delete); the network check runs outside any transaction; its outcome is recorded in a second one,
  // only if no other check was recorded since this one started (review F3) — otherwise 409, and the newer stands.
  routes.post("/v1/targets/:targetId/verify", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const targetId = c.req.param("targetId");
    if (!ID_PATTERNS.tgt.test(targetId)) return problem(c, "not-found");
    const actor = auditActor(c);
    const taken = await db.tx({ organizationId }, async (q) => {
      const found = await findTarget(q, targetId);
      if (found === null) return null;
      const access = await targetAccess(q, c.var.principal, found.target);
      if (access !== "ok") return access;
      const attempt = await takeVerifyAttempt(q, { organizationId, host: found.target.host, at: now() });
      if (!attempt.allowed) return attempt;
      return {
        allowed: true as const,
        host: found.target.host,
        token: found.token,
        lastCheckedAt: found.target.last_checked_at,
      };
    });
    if (taken === null || taken === "hidden") return problem(c, "not-found");
    if (taken === "forbidden") return problem(c, "forbidden");
    if (!taken.allowed) {
      c.header("Retry-After", String(taken.retryAfterS));
      return problem(c, "too-many-verifications");
    }
    const checked = await runCheck(network, taken.host, taken.token, now());
    const at = new Date(checked.result.checked_at);
    const ended = await c.get("stillAllowed")?.();
    if (ended) return problem(c, ended);
    const recorded = await db.tx({ organizationId }, async (q) => {
      // Slice 26j: the access can end while the check runs; then its outcome is nobody's to record.
      const current = await findTarget(q, targetId);
      if (current === null) return "not-found" as const;
      const still = await targetAccess(q, c.var.principal, current.target);
      if (still !== "ok") return still === "hidden" ? ("not-found" as const) : ("forbidden" as const);
      const target = await recordCheck(q, targetId, checked.outcome, at, {
        guard: { lastCheckedAt: taken.lastCheckedAt },
      });
      if (target !== null) {
        // The check's outcome changes the target: its entry is written with it. A refused attempt (429) changes
        // nothing but the attempt count, and writes none.
        await audit(q, actor, {
          action: "target.verify",
          appId: target.app_id ?? undefined,
          target: { kind: "target", id: targetId },
          summary: `Checked the ownership of ${target.host}: ${
            checked.outcome.verified ? `verified by ${checked.outcome.method}` : "not verified"
          }.`,
          at,
        });
        return target;
      }
      // Deleted while it was being checked, or a newer check was recorded meanwhile.
      return (await findTarget(q, targetId)) === null ? ("not-found" as const) : ("conflict" as const);
    });
    if (typeof recorded === "string") return problem(c, recorded);
    return c.json({ target: recorded, result: checked.result } satisfies VerifyTargetResponse);
  });

  // --- Rules of Engagement -------------------------------------------------------------------------------

  routes.get("/v1/rules-of-engagement", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const versions = await db.tx({ organizationId }, (q) => listVersions(q));
    return c.json({ versions } satisfies ListRulesOfEngagementResponse);
  });

  routes.get("/v1/rules-of-engagement/current", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const version = await db.tx({ organizationId }, async (q) => {
      const current = await currentVersion(q);
      const appIds = await appScope(q, c.var.principal);
      if (current === null || appIds === null) return current;
      // Slice 26i: a Member sees the limits their Campaign runs under, not other Apps' targets nor anyone's address.
      const theirs = new Set((await listTargets(q, { appIds })).map((target) => target.id));
      return { ...current, scope: current.scope.filter((id) => theirs.has(id)), contacts: [], partial: true as const };
    });
    return c.json({ version } satisfies CurrentRulesOfEngagementResponse);
  });

  // Signing: the typed confirmation is checked by the schema; every scope target must be a target of this
  // Organization, verified within the last 26 hours, at the moment of signing. The signer is the admin key.
  routes.post(
    "/v1/rules-of-engagement",
    admin,
    limitBody(),
    validateJson(SignRulesOfEngagementRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const body = c.req.valid("json");
      const content: RulesOfEngagementContent = {
        scope: body.scope,
        exclusions: body.exclusions,
        intensity: body.intensity,
        window: body.window,
        contacts: body.contacts,
        // Slice 15b (O-2): signed with the rest when the Rules allow query strings.
        ...(roeQueries(body) === "allowed" ? { queries: "allowed" as const } : {}),
        // Slice 55 (D-390): and when they allow test accounts of the target.
        ...(roeAccounts(body) === "allowed" ? { accounts: "allowed" as const } : {}),
      };
      // Slice 18a: signing needs a reason.
      const missing = reasonMissing(c);
      if (missing !== null) return missing;
      const actor = auditActor(c);
      const contentSha256 = rulesOfEngagementSha256(content);
      const signedAt = now();
      const outcome = await db.tx({ organizationId }, async (q) => {
        await lockOrganization(q, organizationId);
        const errors: ProblemError[] = [];
        for (const [index, targetId] of content.scope.entries()) {
          const found = await findTarget(q, targetId);
          if (found === null || !freshlyVerified(found.target, signedAt)) {
            errors.push({ path: `scope.${index}`, message: NOT_SIGNABLE });
          }
        }
        if (errors.length > 0) return { errors };
        const version = await insertVersion(q, {
          organizationId,
          id: newId("roe"),
          content,
          signedBy: actorId,
          signedAt,
          contentSha256,
        });
        // The contacts (email addresses) stay out of the entry: it counts them.
        await audit(q, actor, {
          action: "rules_of_engagement.sign",
          target: { kind: "rules_of_engagement", id: version.id },
          summary: `Signed Rules of Engagement for ${content.scope.length} targets at ${content.intensity} intensity, ${content.exclusions.length} exclusions, ${content.contacts.length} contacts${roeQueries(content) === "allowed" ? ", query strings allowed" : ""}${roeAccounts(content) === "allowed" ? ", test accounts allowed" : ""} (content ${contentSha256.slice(0, 12)}).`,
          at: signedAt,
        });
        return { version };
      });
      if ("errors" in outcome) return problem(c, "validation", outcome.errors);
      return c.json({ version: outcome.version } satisfies RulesOfEngagementResponse, 201);
    },
  );

  // --- Authorization (dry) -------------------------------------------------------------------------------

  // `at` (default now) places the test in the window; freshness is always judged now (review F6).
  routes.post("/v1/prove/authorize", admin, limitBody(), validateJson(DryAuthorizeRequestSchema), async (c) => {
    const { organizationId } = c.var.principal;
    const body = c.req.valid("json");
    const at = now();
    const result = await evaluateAuthorization(db, organizationId, { ...body, at: body.at ?? at.toISOString() }, at);
    return c.json(result satisfies AuthorizeResult);
  });

  return routes;
}
