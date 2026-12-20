import { Hono } from "hono";
import type { WindowLimiter } from "../attestation/limiter.ts";
import { type AppEnv, requireKey } from "../auth/authenticate.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { billingOf } from "../stores/billing.ts";

// Billing (slice 29a): `GET /v1/billing`, admin keys only, tenant-isolated by row-level security. The plan (Free until a
// subscription says otherwise), the plans on offer, and this UTC month's usage against the plan's included amounts.
// Reads take from the per-Organization budget of audit reads, as usage does.

export function billingRoutes(deps: { db: Db; reads: WindowLimiter; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db, reads } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();

  routes.get("/v1/billing", requireKey(db, "admin"), async (c) => {
    const { organizationId } = c.var.principal;
    const at = now();
    const taken = reads.take(organizationId, at.getTime());
    if (!taken.allowed) {
      c.header("Retry-After", String(taken.retryAfterS));
      return problem(c, "too-many-audit-reads");
    }
    const body = await db.tx({ organizationId }, (q) => billingOf(q, organizationId, at));
    if (body === null) return problem(c, "not-found");
    return c.json(body);
  });

  return routes;
}
