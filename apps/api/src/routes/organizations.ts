import {
  CreateOrganizationRequestSchema,
  type CreateOrganizationResponse,
  type OrganizationResponse,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, operatorActor, quoted, requestIdOf } from "../audit.ts";
import { type AppEnv, requireKey } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { globalGuardSwitch } from "../stores/guard-switch.ts";
import { insertKey } from "../stores/keys.ts";
import { findOrganization, insertOrganization } from "../stores/organizations.ts";
import { globalSafeMode } from "../stores/safe-mode.ts";
import { validateJson } from "../validate.ts";

export function organizationRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();

  // Creates the Organization and its first admin key. The key leaves the API in this response only. Public (no key
  // exists yet); its audit entry is the Organization's first, by the key it creates (slice 18a).
  routes.post("/v1/organizations", limitBody(), validateJson(CreateOrganizationRequestSchema), async (c) => {
    const { name } = c.req.valid("json");
    const id = newId("org");
    const adminKey = generateKey("admin");
    const keyId = newId("key");
    const reason = c.get("reason");
    const organization = await db.tx({ organizationId: id }, async (q) => {
      const created = await insertOrganization(q, { id, name });
      await insertKey(q, { id: keyId, organizationId: id, kind: "admin", generated: adminKey });
      await audit(
        q,
        { organizationId: id, keyId, requestId: requestIdOf(c), reason },
        {
          action: "organization.create",
          target: { kind: "organization", id },
          summary: `Created the Organization ${quoted(name)} and its first admin key ${keyId}.`,
          at: now(),
        },
      );
      // Review M2: created during global safe mode, the Organization is in it from its first moment, and its chain
      // says so here — the throw's fan-out named only the Organizations of its time, the lift's names this one too.
      const global = await globalSafeMode(q, id);
      if (global !== null) {
        await audit(q, operatorActor(id, requestIdOf(c), global.reason), {
          action: "platform.safe_mode.enable",
          target: { kind: "organization", id },
          summary: `This Organization was created during global safe mode, in force since ${global.since}: every App Environment only observes; Containments still block.`,
          at: now(),
        });
      }
      // Slice 18i, step D: likewise the global Guard switch, when it is not on.
      const guard = await globalGuardSwitch(q, id);
      if (guard !== null) {
        await audit(q, operatorActor(id, requestIdOf(c), guard.reason), {
          action: "platform.guard.update",
          target: { kind: "organization", id },
          summary: `This Organization was created while the operator had set Guard from on to ${guard.level} for every App, since ${guard.since}.`,
          at: now(),
        });
      }
      return created;
    });
    const { key, prefix, last4 } = adminKey;
    return c.json({ organization, admin_key: { key, prefix, last4 } } satisfies CreateOrganizationResponse, 201);
  });

  routes.get("/v1/organization", requireKey(db, "admin"), async (c) => {
    const { organizationId } = c.var.principal;
    const organization = await db.tx({ organizationId }, (q) => findOrganization(q, organizationId));
    if (organization === null) return problem(c, "not-found");
    return c.json({ organization } satisfies OrganizationResponse);
  });

  return routes;
}
