import {
  type AllowlistEntry,
  type AllowlistEntryResponse,
  CONTAINMENT_LIMITS,
  CreateAllowlistEntryRequestSchema,
  ID_PATTERNS,
  type ListAllowlistResponse,
} from "@antireverse/protocol";
import { newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, auditActor } from "../audit.ts";
import { type AppEnv, appAccess, appScope, requireKey, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { lockOrganization } from "../stores/alert-channels.ts";
import {
  allowlistHas,
  countAllowlist,
  deleteAllowlistEntry,
  findAllowlistEntry,
  insertAllowlistEntry,
  listAllowlist,
} from "../stores/allowlist.ts";
import { findApp } from "../stores/apps.ts";
import { validateJson } from "../validate.ts";

/** SQL state of a unique violation: the same CIDR added twice at once. */
const UNIQUE_VIOLATION = "23505";

/** The Organization's never-block ranges. Every App's Policy Bundle carries them; Shield lets them through. */
export function allowlistRoutes(deps: { db: Db; now?: () => Date }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  // Slice 24b3: adding an entry exempts addresses from every Rule; a member needs a recent step-up for it.
  const stepUp = requireStepUp(db);

  routes.get("/v1/allowlist", admin, async (c) => {
    const { organizationId } = c.var.principal;
    // Slice 26f1: a Member sees the entries of their Apps only, never the Organization-wide ones.
    const entries = await db.tx({ organizationId }, async (q) => {
      const scope = await appScope(q, c.var.principal);
      return listAllowlist(q, scope ?? undefined);
    });
    return c.json({ entries } satisfies ListAllowlistResponse);
  });

  // The CIDR must be canonical (400 otherwise, nothing is rewritten); the same CIDR twice, or one past the
  // limit, is a 409.
  routes.post(
    "/v1/allowlist",
    admin,
    stepUp,
    limitBody(),
    validateJson(CreateAllowlistEntryRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const { cidr, note, app_id: appId } = c.req.valid("json");
      // A Member adds entries for an App they administer, never an Organization-wide one.
      if (c.var.principal.role === "member" && appId === undefined) return problem(c, "forbidden");
      const actor = auditActor(c);
      // A failed statement aborts the transaction, so a concurrent duplicate is caught outside it.
      let result: AllowlistEntry | "allowlist-duplicate" | "allowlist-limit" | "not-found" | "forbidden";
      try {
        result = await db.tx({ organizationId }, async (q) => {
          // Serialises additions per Organization, so that the limit holds under concurrent requests.
          await lockOrganization(q, organizationId);
          if (appId !== undefined) {
            // The App is the Organization's (another's is invisible here) and, for a Member, one they administer.
            if ((await findApp(q, appId)) === null) return "not-found";
            const access = await appAccess(q, c.var.principal, appId, "write");
            if (access !== "ok") return access === "hidden" ? "not-found" : "forbidden";
          }
          if (await allowlistHas(q, cidr, appId ?? null)) return "allowlist-duplicate";
          if ((await countAllowlist(q)) >= CONTAINMENT_LIMITS.allowlistMax) return "allowlist-limit";
          const at = now();
          const entry = await insertAllowlistEntry(q, {
            organizationId,
            id: newId("alw"),
            cidr,
            note,
            createdAt: at,
            createdBy: actorId,
            appId: appId ?? null,
          });
          await audit(q, actor, {
            action: "allowlist_entry.create",
            target: { kind: "allowlist_entry", id: entry.id },
            ...(appId === undefined ? {} : { appId }),
            summary: `Added ${cidr} to the never-block allowlist${appId === undefined ? "" : ` of the App ${appId}`}.`,
            at,
          });
          return entry;
        });
      } catch (error) {
        if ((error as { code?: unknown }).code !== UNIQUE_VIOLATION) throw error;
        result = "allowlist-duplicate";
      }
      if (result === "not-found" || result === "forbidden") return problem(c, result);
      if (typeof result === "string") return problem(c, "conflict", undefined, result);
      return c.json({ entry: result } satisfies AllowlistEntryResponse, 201);
    },
  );

  routes.delete("/v1/allowlist/:entryId", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const entryId = c.req.param("entryId");
    const actor = auditActor(c);
    // A malformed id is an entry that does not exist; another Organization's is invisible to the transaction.
    const deleted = ID_PATTERNS.alw.test(entryId)
      ? await db.tx<boolean | "forbidden">({ organizationId }, async (q) => {
          const entry = await findAllowlistEntry(q, entryId);
          if (entry === null) return false;
          // Slice 26f1: a Member removes entries of an App they administer; Organization-wide ones do not exist for them.
          if (c.var.principal.role === "member") {
            if (entry.app_id === null) return false;
            const access = await appAccess(q, c.var.principal, entry.app_id, "write");
            if (access !== "ok") return access === "hidden" ? false : "forbidden";
          }
          const cidr = await deleteAllowlistEntry(q, entryId);
          if (cidr === null) return false;
          await audit(q, actor, {
            action: "allowlist_entry.delete",
            appId: entry.app_id ?? undefined,
            target: { kind: "allowlist_entry", id: entryId },
            summary: `Removed ${cidr} from the never-block allowlist.`,
            at: now(),
          });
          return true;
        })
      : false;
    if (deleted === "forbidden") return problem(c, "forbidden");
    if (!deleted) return problem(c, "not-found");
    return c.body(null, 204);
  });

  return routes;
}
