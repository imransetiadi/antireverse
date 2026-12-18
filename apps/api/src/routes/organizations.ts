import {
  CreateOrganizationRequestSchema,
  type CreateOrganizationResponse,
  type OrganizationResponse,
} from "@antireverse/protocol";
import { generateKey, newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { audit, operatorActor, quoted, requestIdOf } from "../audit.ts";
import { type AppEnv, requireKey } from "../auth/authenticate.ts";
import { insertMembership } from "../auth/sessions.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { globalGuardSwitch } from "../stores/guard-switch.ts";
import { insertKey } from "../stores/keys.ts";
import { findOrganization, insertOrganization } from "../stores/organizations.ts";
import { globalSafeMode } from "../stores/safe-mode.ts";
import { validateJson } from "../validate.ts";

/**
 * Creates an Organization and its first admin key, in one transaction with its first audit entry: by the key it creates
 * (`POST /v1/organizations`), or (slice 24a) by the signed-in user who becomes its Owner (`POST /v1/me/organizations`).
 * The key leaves the API in the answer only.
 */
export async function createNewOrganization(
  db: Db,
  input: { name: string; requestId: string; reason: string | undefined; at: () => Date; ownerUserId?: string },
): Promise<CreateOrganizationResponse> {
  const { name, requestId, reason, at, ownerUserId } = input;
  const id = newId("org");
  const adminKey = generateKey("admin");
  const keyId = newId("key");
  const organization = await db.tx({ organizationId: id }, async (q) => {
    const created = await insertOrganization(q, { id, name });
    await insertKey(q, { id: keyId, organizationId: id, kind: "admin", generated: adminKey });
    if (ownerUserId !== undefined) {
      await insertMembership(q, { organizationId: id, userId: ownerUserId, role: "owner", at: at() });
    }
    await audit(
      q,
      ownerUserId === undefined
        ? { organizationId: id, keyId, requestId, reason }
        : { organizationId: id, kind: "user", userId: ownerUserId, requestId, reason },
      {
        action: "organization.create",
        target: { kind: "organization", id },
        summary:
          ownerUserId === undefined
            ? `Created the Organization ${quoted(name)} and its first admin key ${keyId}.`
            : `Created the Organization ${quoted(name)}, its Owner ${ownerUserId} and its first admin key ${keyId}.`,
        at: at(),
      },
    );
    // Review M2: created during global safe mode, the Organization is in it from its first moment, and its chain
    // says so here — the throw's fan-out named only the Organizations of its time, the lift's names this one too.
    const global = await globalSafeMode(q, id);
    if (global !== null) {
      await audit(q, operatorActor(id, requestId, global.reason), {
        action: "platform.safe_mode.enable",
        target: { kind: "organization", id },
        summary: `This Organization was created during global safe mode, in force since ${global.since}: every App Environment only observes; Containments still block.`,
        at: at(),
      });
    }
    // Slice 18i, step D: likewise the global Guard switch, when it is not on.
    const guard = await globalGuardSwitch(q, id);
    if (guard !== null) {
      await audit(q, operatorActor(id, requestId, guard.reason), {
        action: "platform.guard.update",
        target: { kind: "organization", id },
        summary: `This Organization was created while the operator had set Guard from on to ${guard.level} for every App, since ${guard.since}.`,
        at: at(),
      });
    }
    return created;
  });
  const { key, prefix, last4 } = adminKey;
  return { organization, admin_key: { key, prefix, last4 } };
}

/** The variable that opens the public signup route. */
export const PUBLIC_SIGNUP_VARIABLE = "AR_PUBLIC_ORGANIZATIONS";

/** `AR_PUBLIC_ORGANIZATIONS`: `1` opens `POST /v1/organizations`; unset, empty or `0` leaves it closed; else the start stops. */
export function readPublicSignupSetting(env: Record<string, string | undefined>): boolean {
  const value = env[PUBLIC_SIGNUP_VARIABLE];
  if (value === undefined || value === "" || value === "0") return false;
  if (value === "1") return true;
  throw new Error(`${PUBLIC_SIGNUP_VARIABLE} must be 1 (open) or 0 (closed).`);
}

export function organizationRoutes(deps: {
  db: Db;
  now?: (() => Date) | undefined;
  /** Slice 24c3: whether `POST /v1/organizations` answers. Default: closed. */
  publicOrganizations?: boolean | undefined;
}): Hono<AppEnv> {
  const { db } = deps;
  const publicSignup = deps.publicOrganizations === true;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();

  // Creates the Organization and its first admin key. The key leaves the API in this response only. Public (no key
  // exists yet); its audit entry is the Organization's first, by the key it creates (slice 18a). Slice 24c3: closed
  // unless the operator opens it; the answer does not depend on the body.
  routes.post(
    "/v1/organizations",
    (c, next) => (publicSignup ? next() : problem(c, "signup-closed")),
    limitBody(),
    validateJson(CreateOrganizationRequestSchema),
    async (c) => {
      const { name } = c.req.valid("json");
      const created = await createNewOrganization(db, {
        name,
        requestId: requestIdOf(c),
        reason: c.get("reason"),
        at: now,
      });
      return c.json(created satisfies CreateOrganizationResponse, 201);
    },
  );

  routes.get("/v1/organization", requireKey(db, "admin"), async (c) => {
    const { organizationId } = c.var.principal;
    const organization = await db.tx({ organizationId }, (q) => findOrganization(q, organizationId));
    if (organization === null) return problem(c, "not-found");
    return c.json({ organization } satisfies OrganizationResponse);
  });

  return routes;
}
