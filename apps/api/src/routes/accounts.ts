import {
  AUTH_LIMITS,
  ClaimOrganizationRequestSchema,
  type ClaimOrganizationResponse,
  CreateMyOrganizationRequestSchema,
  type CreateOrganizationResponse,
  EmailStartRequestSchema,
  EmailVerifyRequestSchema,
  type MembersResponse,
  type MeResponse,
  SESSION_TOKEN_PATTERN,
  type SessionResponse,
} from "@antireverse/protocol";
import { generateEmailCode, hashKey, parseKey } from "@antireverse/protocol/server";
import type { Context } from "hono";
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { audit, requestIdOf } from "../audit.ts";
import { type AppEnv, lookUpKey, presentedKey, requireKey } from "../auth/authenticate.ts";
import {
  consumeCode,
  createSession,
  findSession,
  findUser,
  insertMembership,
  issueCode,
  organizationMembers,
  revokeSession,
  type SessionUser,
  userMemberships,
} from "../auth/sessions.ts";
import type { SignInDeps } from "../auth/sign-in.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { problem } from "../problem.ts";
import { findOrganization } from "../stores/organizations.ts";
import { validateJson } from "../validate.ts";
import { createNewOrganization } from "./organizations.ts";

// Slice 24a: sign-in by a one-time code mailed to the address, sessions, and what a signed-in user does before acting
// in an Organization (list theirs, create one, claim one made before accounts). Acting in an Organization goes through
// the admin routes with the session token and `X-Airverse-Organization` (`requireKey` in auth/authenticate.ts).

type SessionEnv = AppEnv & { Variables: { session: SessionUser } };

const HOUR_S = 3_600;

export function accountRoutes(deps: {
  db: Db;
  now?: (() => Date) | undefined;
  signIn?: SignInDeps | undefined;
}): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const sink = deps.signIn?.sink;
  const codesPerDay = deps.signIn?.codesPerDay ?? AUTH_LIMITS.codesPerDayDefault;
  const routes = new Hono<AppEnv>();

  /** Requires a live session token in `Authorization: Bearer ars_…`; one 401 for every failure. */
  const requireSession = createMiddleware<SessionEnv>(async (c, next) => {
    const token = presentedKey(c);
    if (token === undefined || !SESSION_TOKEN_PATTERN.test(token)) return problem(c, "unauthorized");
    const session = await findSession(db, hashKey(token), now());
    if (session === null) return problem(c, "unauthorized");
    c.set("session", session);
    return next();
  });

  // Mails a code to the address, within the caps. 202 whether or not an account exists for it.
  routes.post("/v1/auth/email/start", limitBody(), validateJson(EmailStartRequestSchema), async (c) => {
    if (sink === undefined) return problem(c, "sign-in-unavailable");
    const { email } = c.req.valid("json");
    const code = generateEmailCode();
    const outcome = await issueCode(db, { email, code, at: now(), codesPerDay });
    if (outcome !== "issued") {
      // The caps are rolling: the address's in an hour, the service's in a day.
      if (outcome === "address-limit") {
        c.header("Retry-After", String(HOUR_S));
        return problem(c, "too-many-sign-in-codes");
      }
      c.header("Retry-After", String(24 * HOUR_S));
      return problem(c, "too-many-sign-in-codes-today");
    }
    sink.send(email, code);
    return c.body(null, 202);
  });

  // Trades the code for a session. The token leaves the API in this answer only.
  routes.post("/v1/auth/email/verify", limitBody(), validateJson(EmailVerifyRequestSchema), async (c) => {
    const { email, code } = c.req.valid("json");
    const at = now();
    const signedIn = await consumeCode(db, { email, code, at });
    if (signedIn === null) return problem(c, "sign-in-failed");
    const session = await createSession(db, signedIn.userId, at);
    // A sign-in is written into the chain of each Organization the user is a member of (SC-LOG-02): by the user,
    // naming the Organization, never the address.
    for (const membership of await userMemberships(db, signedIn.userId)) {
      await db.tx({ organizationId: membership.id }, (q) =>
        audit(
          q,
          {
            organizationId: membership.id,
            kind: "user",
            userId: signedIn.userId,
            requestId: requestIdOf(c),
            reason: undefined,
          },
          {
            action: "user.sign_in",
            target: { kind: "organization", id: membership.id },
            summary: `The user ${signedIn.userId} signed in.`,
            at,
          },
        ),
      );
    }
    return c.json({
      session: { token: session.token, expires_at: session.expiresAt.toISOString() },
      user: { id: signedIn.userId, email: signedIn.email },
    } satisfies SessionResponse);
  });

  routes.post("/v1/auth/sign-out", requireSession, async (c) => {
    await revokeSession(db, hashKey(presentedKey(c) ?? ""), now());
    return c.body(null, 204);
  });

  routes.get("/v1/me", requireSession, async (c) => {
    const { userId } = c.var.session;
    const user = await findUser(db, userId);
    if (user === null) return problem(c, "unauthorized");
    return c.json({
      user: { id: user.id, email: user.email, created_at: user.createdAt.toISOString() },
      organizations: await userMemberships(db, userId),
    } satisfies MeResponse);
  });

  // A new Organization whose Owner is the signed-in user, and its first admin key (once, in the answer).
  routes.post(
    "/v1/me/organizations",
    requireSession,
    limitBody(),
    validateJson(CreateMyOrganizationRequestSchema),
    async (c) => {
      const { name } = c.req.valid("json");
      const created = await createNewOrganization(db, {
        name,
        requestId: requestIdOf(c),
        reason: c.get("reason"),
        at: now,
        ownerUserId: c.var.session.userId,
      });
      return c.json(created satisfies CreateOrganizationResponse, 201);
    },
  );

  // An Organization made before accounts becomes the signed-in user's, who proves it with one of its admin keys. Only
  // while it has no member at all: an Organization with an Owner is not claimed again (409 organization-claimed).
  routes.post(
    "/v1/me/organizations/claim",
    requireSession,
    limitBody(),
    validateJson(ClaimOrganizationRequestSchema),
    async (c) => claim(c, c.req.valid("json").admin_key),
  );

  async function claim(c: Context<SessionEnv>, adminKey: string): Promise<Response> {
    if (parseKey(adminKey) === null) return problem(c, "claim-refused");
    const found = await lookUpKey(db, hashKey(adminKey));
    if (found === null || found.key.kind !== "admin") return problem(c, "claim-refused");
    if (found.pending) return problem(c, "organization-deletion-pending");
    const { organizationId, actorId: keyId } = found.key;
    const { userId } = c.var.session;
    const at = now();
    const outcome = await db.tx({ organizationId }, async (q) => {
      const organization = await findOrganization(q, organizationId);
      if (organization === null) return "refused" as const;
      if ((await organizationMembers(q)).length > 0) return "claimed" as const;
      await insertMembership(q, { organizationId, userId, role: "owner", at });
      await audit(
        q,
        { organizationId, kind: "user", userId, requestId: requestIdOf(c), reason: c.get("reason") },
        {
          action: "organization.claim",
          target: { kind: "organization", id: organizationId },
          summary: `The user ${userId} became the Owner, proving it with the admin key ${keyId}.`,
          at,
        },
      );
      return organization;
    });
    if (outcome === "refused") return problem(c, "claim-refused");
    if (outcome === "claimed") return problem(c, "conflict", undefined, "organization-claimed");
    return c.json({
      organization: { id: outcome.id, name: outcome.name, role: "owner" },
    } satisfies ClaimOrganizationResponse);
  }

  // The Organization's members (slice 24a: its Owner). An admin route: an admin key or a member reads it.
  routes.get("/v1/members", requireKey(db, "admin"), async (c) => {
    const { organizationId } = c.var.principal;
    const members = await db.tx({ organizationId }, (q) => organizationMembers(q));
    return c.json({ members } satisfies MembersResponse);
  });

  return routes;
}
