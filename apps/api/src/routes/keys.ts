import {
  type ApiKeysResponse,
  AUTH_LIMITS,
  CreateApiKeyRequestSchema,
  type CreateApiKeyResponse,
  ID_PATTERNS,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, requestIdOf } from "../audit.ts";
import { type AppEnv, requireKey, requireOwner, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { findApp } from "../stores/apps.ts";
import { createNamedAdminKey, type KeyRow, listKeys, revokeAdminKey } from "../stores/keys.ts";
import { validateJson } from "../validate.ts";

// Slice 24c2: the API keys page. Any admin principal lists the Organization's keys (never a secret). Only an Owner, a
// signed-in member, makes an admin key (the key leaves the API in that answer only) or revokes one. Shield keys are
// made with their App and left alone here. Every change is audited by the user and names the key's id, never the key.

const wire = (row: KeyRow): ApiKeysResponse["keys"][number] => ({
  id: row.id,
  kind: row.kind,
  name: row.name,
  prefix: row.prefix,
  last4: row.last4,
  app_id: row.appId,
  environment: row.environment,
  created_at: row.createdAt.toISOString(),
  created_by: row.createdBy,
  expires_at: row.expiresAt?.toISOString() ?? null,
  revoked_at: row.revokedAt?.toISOString() ?? null,
});

export function keyRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  const stepUp = requireStepUp(db);

  routes.get("/v1/keys", admin, async (c) => {
    const rows = await db.tx({ organizationId: c.var.principal.organizationId }, (q) => listKeys(q));
    return c.json({ keys: rows.map(wire) } satisfies ApiKeysResponse);
  });

  routes.post(
    "/v1/keys",
    admin,
    requireOwner,
    stepUp,
    limitBody(),
    validateJson(CreateApiKeyRequestSchema),
    async (c) => {
      const { organizationId, actorId } = c.var.principal;
      const { name, expires_in_days: days, app_id: appId } = c.req.valid("json");
      const at = now();
      const expiresAt = days === undefined ? null : new Date(at.getTime() + days * 86_400_000);
      const generated = generateKey("admin");
      const id = newId("key");
      const made = await db.tx({ organizationId }, async (q) => {
        if (appId !== undefined && (await findApp(q, appId)) === null) return "no-app" as const;
        const row = await createNamedAdminKey(q, {
          appId,
          id,
          organizationId,
          generated,
          name,
          createdBy: actorId,
          at,
          expiresAt,
          limit: AUTH_LIMITS.adminKeysPerOrganization,
        });
        if (row === "limit") return row;
        await audit(
          q,
          { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
          {
            action: "key.create",
            appId,
            target: { kind: "api_key", id },
            summary: `The user ${actorId} made the admin key ${id} named "${name}"${
              appId === undefined ? "" : ` for the App ${appId}`
            }, ${expiresAt === null ? "with no expiry" : `expiring ${expiresAt.toISOString()}`}.`,
            at,
          },
        );
        return row;
      });
      if (made === "no-app") return problem(c, "not-found");
      if (made === "limit") return problem(c, "conflict", undefined, "key-limit");
      return c.json({ admin_key: { ...wire(made), key: generated.key } } satisfies CreateApiKeyResponse, 201);
    },
  );

  routes.delete("/v1/keys/:id", admin, requireOwner, stepUp, async (c) => {
    const { organizationId, actorId } = c.var.principal;
    const id = c.req.param("id");
    if (!ID_PATTERNS.key.test(id)) return problem(c, "not-found");
    const at = now();
    const revoked = await db.tx({ organizationId }, async (q) => {
      const row = await revokeAdminKey(q, id, actorId, at);
      if (row === null) return false;
      await audit(
        q,
        { organizationId, kind: "user", userId: actorId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "key.revoke",
          appId: row.appId ?? undefined,
          target: { kind: "api_key", id },
          summary: `The user ${actorId} revoked the admin key ${id}${row.name === null ? "" : ` named "${row.name}"`}.`,
          at,
        },
      );
      return true;
    });
    return revoked ? c.body(null, 204) : problem(c, "not-found");
  });

  return routes;
}
