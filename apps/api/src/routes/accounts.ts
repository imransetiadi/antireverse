import {
  type AcceptInvitationResponse,
  AUTH_LIMITS,
  CLIENT_ADDRESS_HEADER,
  ClaimOrganizationRequestSchema,
  type ClaimOrganizationResponse,
  CreateMyOrganizationRequestSchema,
  type CreateOrganizationResponse,
  EmailStartRequestSchema,
  EmailVerifyRequestSchema,
  ID_PATTERNS,
  type MembersResponse,
  type MeResponse,
  parseAddress,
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
  isMember,
  issueCode,
  organizationMembers,
  respondToInvitation,
  revokeSession,
  type SessionUser,
  userInvitations,
  userMemberships,
} from "../auth/sessions.ts";
import type { SignInDeps } from "../auth/sign-in.ts";
import { logSignInRefused } from "../auth/sign-in-failure.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import { addressPrefix } from "../prefix.ts";
import { problem } from "../problem.ts";
import { findOrganization } from "../stores/organizations.ts";
import { validateJson } from "../validate.ts";
import type { ClientAddress } from "./beacon.ts";
import { createNewOrganization } from "./organizations.ts";

// Slice 24a: sign-in by a one-time code mailed to the address, sessions, and what a signed-in user does before acting
// in an Organization (list theirs, create one, claim one made before accounts). Acting in an Organization goes through
// the admin routes with the session token and `X-Airverse-Organization` (`requireKey` in auth/authenticate.ts).

type SessionEnv = AppEnv & { Variables: { session: SessionUser } };

const HOUR_S = 3_600;
const DAY_S = 24 * HOUR_S;

/** 127.0.0.0/8 or ::1 (an IPv4-mapped address is its IPv4 address). */
function isLoopback(address: string | undefined): boolean {
  const parsed = parseAddress(address);
  if (parsed === null) return false;
  const words = parsed.words;
  if (parsed.version === 4) return (words[0] as number) >> 8 === 127;
  return words.slice(0, 7).every((word) => word === 0) && words[7] === 1;
}

/**
 * The client network a sign-in code is asked from, as the prefix the code row keeps (never the full address). A peer
 * on loopback is the Console (the API listens on localhost only, D-018), which forwards its visitor's address in
 * `X-Airverse-Client-Address`; from any other peer, or when that value is not one address, the peer's own counts.
 */
export function signInClient(c: Context, clientAddress: ClientAddress): string {
  const peer = clientAddress(c);
  let address = peer;
  if (isLoopback(peer)) {
    const forwarded = c.req.header(CLIENT_ADDRESS_HEADER)?.trim();
    if (forwarded !== undefined && parseAddress(forwarded) !== null) address = forwarded;
  }
  return addressPrefix(address) ?? "unknown";
}

export function accountRoutes(deps: {
  db: Db;
  now?: (() => Date) | undefined;
  signIn?: SignInDeps | undefined;
  /** The socket's peer address of a request. Default: none known (every request counts as the client "unknown"). */
  clientAddress?: ClientAddress | undefined;
  logger?: Logger | undefined;
}): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const logger = redacting(deps.logger ?? consoleLogger);
  const sink = deps.signIn?.sink;
  const codesPerDay = deps.signIn?.codesPerDay ?? AUTH_LIMITS.codesPerDayDefault;
  const codesPerAddressPerDay = deps.signIn?.codesPerAddressPerDay ?? AUTH_LIMITS.codesPerAddressPerDayDefault;
  const codesPerClientPerDay = deps.signIn?.codesPerClientPerDay ?? AUTH_LIMITS.codesPerClientPerDayDefault;
  const clientAddress: ClientAddress = deps.clientAddress ?? (() => undefined);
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
    const outcome = await issueCode(db, {
      email,
      code,
      at: now(),
      client: signInClient(c, clientAddress),
      codesPerDay,
      codesPerAddressPerDay,
      codesPerClientPerDay,
    });
    // The caps are rolling: the address's in an hour and in a day, the client network's and the service's in a day.
    // None of them says whether the address has an account.
    if (outcome === "address-limit") {
      c.header("Retry-After", String(HOUR_S));
      return problem(c, "too-many-sign-in-codes");
    }
    if (outcome !== "issued") {
      c.header("Retry-After", String(DAY_S));
      if (outcome === "address-daily-limit") return problem(c, "too-many-sign-in-codes-for-address-today");
      if (outcome === "client-limit") return problem(c, "too-many-sign-in-codes-from-client-today");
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
    if (signedIn === null) {
      logSignInRefused(logger, "code", signInClient(c, clientAddress));
      return problem(c, "sign-in-failed");
    }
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
      invitations: (await userInvitations(db, userId, now())).map((row) => ({
        id: row.id,
        organization: { id: row.organizationId, name: row.organizationName },
        role: row.role,
        created_at: row.createdAt.toISOString(),
        expires_at: row.expiresAt.toISOString(),
      })),
    } satisfies MeResponse);
  });

  // Slice 24c1: the signed-in user answers an invitation to their own address. An invitation that does not exist, is
  // another address's, has ended or was answered is one 404 (never says which).
  async function answerInvitation(c: Context<SessionEnv>, accept: boolean): Promise<Response> {
    const id = c.req.param("id") ?? "";
    if (!ID_PATTERNS.inv.test(id)) return problem(c, "not-found");
    const { userId } = c.var.session;
    const at = now();
    const mine = (await userInvitations(db, userId, at)).find((row) => row.id === id);
    if (mine === undefined) return problem(c, "not-found");
    const organizationId = mine.organizationId;
    const outcome = await db.tx({ organizationId }, async (q) => {
      const alreadyMember = accept && (await isMember(q, organizationId, userId));
      const role = await respondToInvitation(q, { id, userId, accept, at });
      if (role === null) return alreadyMember ? ("already-member" as const) : ("gone" as const);
      await audit(
        q,
        { organizationId, kind: "user", userId, requestId: requestIdOf(c), reason: undefined },
        {
          action: accept ? "member.join" : "member.decline",
          target: { kind: "invitation", id },
          summary: accept
            ? `The user ${userId} accepted the invitation ${id} and joined as ${role}.`
            : `The user ${userId} declined the invitation ${id}.`,
          at,
        },
      );
      return role;
    });
    if (outcome === "gone") return problem(c, "not-found");
    if (outcome === "already-member") return problem(c, "conflict", undefined, "already-member");
    if (!accept) return c.body(null, 204);
    return c.json({
      organization: { id: organizationId, name: mine.organizationName, role: outcome },
    } satisfies AcceptInvitationResponse);
  }

  routes.post("/v1/me/invitations/:id/accept", requireSession, limitBody(), (c) => answerInvitation(c, true));
  routes.post("/v1/me/invitations/:id/decline", requireSession, limitBody(), (c) => answerInvitation(c, false));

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
    const found = await lookUpKey(db, hashKey(adminKey), now());
    // Slice 26j: a key made for one App proves that App, not the Organization.
    if (found === null || found.key.kind !== "admin" || found.key.role === "member") return problem(c, "claim-refused");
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
