import {
  type AppResponse,
  type AppSetupResponse,
  CreateAppRequestSchema,
  type CreateAppResponse,
  ENVIRONMENTS,
  ID_PATTERNS,
  type ListAppsResponse,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { z } from "zod";
import { audit, auditActor, quoted } from "../audit.ts";
import { type AppEnv, requireKey } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { findApp, insertApp, listApps, listGrantedApps } from "../stores/apps.ts";
import { mayAddApp } from "../stores/billing.ts";
import { insertKey } from "../stores/keys.ts";
import { appSetup, firstEnvironment } from "../stores/setup.ts";
import { shieldVersions } from "../stores/shield-versions.ts";
import { validateJson, validateQuery } from "../validate.ts";

/** `?environment=`: optional; without it, the set-up is of the Environment of the App's first Shield key. */
const SetupQuerySchema = z.object({ environment: z.enum(ENVIRONMENTS).optional() });

export function appRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");

  // Creates the App and one Shield key for the chosen Environment. The key leaves the API in this response only.
  routes.post("/v1/apps", admin, limitBody(), validateJson(CreateAppRequestSchema), async (c) => {
    const { organizationId } = c.var.principal;
    const { name, environment } = c.req.valid("json");
    const appId = newId("app");
    const shieldKey = generateKey("shield", environment);
    const keyId = newId("key");
    const actor = auditActor(c);
    const app = await db.tx({ organizationId }, async (q) => {
      if (!(await mayAddApp(q, organizationId))) return null;
      const created = await insertApp(q, { id: appId, organizationId, name });
      await insertKey(q, {
        id: keyId,
        organizationId,
        kind: "shield",
        appId,
        environment,
        generated: shieldKey,
      });
      await audit(q, actor, {
        action: "app.create",
        appId,
        target: { kind: "app", id: appId },
        summary: `Created the App ${quoted(name)} and its ${environment} Shield key ${keyId}.`,
        at: now(),
      });
      return created;
    });
    if (app === null) return problem(c, "plan-limit");
    const { key, prefix, last4 } = shieldKey;
    return c.json({ app, shield_key: { key, prefix, last4, environment } } satisfies CreateAppResponse, 201);
  });

  routes.get("/v1/apps", admin, async (c) => {
    const { organizationId, role, actorId } = c.var.principal;
    // Slice 26a: a member without an Organization-wide role sees the Apps granted to them, and no other.
    const apps = await db.tx({ organizationId }, (q) =>
      role === "member" ? listGrantedApps(q, actorId) : listApps(q),
    );
    return c.json({ apps } satisfies ListAppsResponse);
  });

  routes.get("/v1/apps/:appId", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const appId = c.req.param("appId");
    // Another Organization's App is invisible to this transaction: it is "not found" like any other.
    const app = ID_PATTERNS.app.test(appId) ? await db.tx({ organizationId }, (q) => findApp(q, appId)) : null;
    if (app === null) return problem(c, "not-found");
    return c.json({ app } satisfies AppResponse);
  });

  // When each set-up step of one App Environment was first done (slice 16), and the Shield versions that all of the App's
  // Environments report (slice 56): every page of an App and the list of Apps ask for both, so one request answers
  // both. Read only; polled by the Console.
  routes.get("/v1/apps/:appId/setup", admin, validateQuery(SetupQuerySchema), async (c) => {
    const { organizationId } = c.var.principal;
    const appId = c.req.param("appId");
    const query = c.req.valid("query");
    if (!ID_PATTERNS.app.test(appId)) return problem(c, "not-found");
    const answer = await db.tx({ organizationId }, async (q): Promise<AppSetupResponse | null> => {
      // Another Organization's App is invisible to this transaction: "not found" like any other.
      if ((await findApp(q, appId)) === null) return null;
      const environment = query.environment ?? (await firstEnvironment(q, appId)) ?? "development";
      const setup = await appSetup(q, { organizationId, appId, environment });
      return { setup, shield_versions: await shieldVersions(q, { organizationId, appId }) };
    });
    if (answer === null) return problem(c, "not-found");
    return c.json(answer);
  });

  return routes;
}
