import {
  AUTH_LIMITS,
  type Environment,
  ID_PATTERNS,
  type MemberRole,
  ORGANIZATION_HEADER,
  SESSION_TOKEN_PATTERN,
} from "@antireverse/protocol";
import { hashKey, type KeyKind, parseKey } from "@antireverse/protocol/server";
import type { Context, MiddlewareHandler } from "hono";
import { createMiddleware } from "hono/factory";
import type { Db, Queryable } from "../db/db.ts";
import { problem } from "../problem.ts";
import { grantedAppIds, grantRole, hasAdminGrant } from "../stores/app-grants.ts";
import { pendingDeletion } from "../stores/deletions.ts";
import { findActiveKey } from "../stores/keys.ts";
import { findSession, memberRole, type SessionUser, sessionSteppedUp } from "./sessions.ts";

/**
 * Who acts on a tenant's administrative routes: one of its admin keys, or (slice 24a) a signed-in member of it. The
 * id is the key's or the user's: what the audit log, a Containment's or a Campaign's author column stores.
 */
export type TenantActor = { kind: "admin_key"; keyId: string } | { kind: "user"; userId: string };

/** Who a request acts as. Every member comes from the stored key or session, never from the request alone. */
export type Principal =
  | {
      kind: "admin";
      organizationId: string;
      /** The admin key or the member that acts. */
      actor: TenantActor;
      /** The actor's id: the key id, or the user id (slice 24a). */
      actorId: string;
      /** Slice 24c1: a member's role in the Organization, read at this request; absent for an admin key. */
      role?: MemberRole;
      /** Slice 24b: the session of a member, for the step-up gate; absent for an admin key. */
      sessionId?: string;
      /**
       * Slice 24e: the operator requires passkeys and this member is an Owner or Admin here, so that only a step-up by
       * passkey counts for a sensitive act.
       */
      passkeyOnly?: boolean;
    }
  | { kind: "shield"; keyId: string; organizationId: string; appId: string; environment: Environment };

/** The actor as an audit summary names it: "The admin key key_…" or "The user usr_…". */
export function actorLabel(actor: TenantActor): string {
  return actor.kind === "admin_key" ? `The admin key ${actor.keyId}` : `The user ${actor.userId}`;
}

/** The administrative principal of an admin key. */
export function adminKeyPrincipal(keyId: string, organizationId: string): PrincipalOf<"admin"> {
  return { kind: "admin", organizationId, actor: { kind: "admin_key", keyId }, actorId: keyId };
}

export type PrincipalOf<K extends KeyKind> = Extract<Principal, { kind: K }>;

/**
 * The Hono environment of the API: an authenticated route has its principal in `c.var.principal`. Every request has
 * an id (`requestId`, slice 18a); a mutating request may carry a validated reason (`reason`, `X-Airverse-Reason`).
 */
export type AppEnv = {
  Variables: {
    principal: Principal;
    requestId: string;
    reason?: string | undefined;
    /** Slice 24a: the app's clock (`AppDeps.now`), set for every request; session expiry is judged by it. */
    now?: (() => Date) | undefined;
    /** Slice 24e: `AppDeps.requirePasskeys`, set for every request. */
    requirePasskeys?: boolean | undefined;
    /** Slice 43: the kind of error that a schema threw at what the client sent; the request's log line names it. */
    schemaThrew?: string | undefined;
    /**
     * Slice 18d: told by `limitBody` once the whole request body has been read, so that the SLIs time the server
     * from there (a slow client's upload is not server time). Set by the SLO middleware only.
     */
    bodyRead?: (() => void) | undefined;
    /**
     * Slice 26j: set by `requireKey` for an administrative caller. Decides about the same request again, as it stands
     * now: null while it would still be let in with the same role, else the refusal. `limitBody` asks it once the body
     * has arrived, because the caller chooses how long that takes; a route asks it after it waited for the network.
     */
    stillAllowed?: (() => Promise<KeyRefusal | null>) | undefined;
  };
};

const BEARER = /^Bearer (\S+)$/i;

/**
 * The key a request presents as `Authorization: Bearer <key>`, if it presents one. Behind `requireKey`
 * it is the key of the principal. It is a secret: derive from it, never log, store or return it.
 */
export function presentedKey(c: Context): string | undefined {
  return BEARER.exec(c.req.header("authorization") ?? "")?.[1];
}

/**
 * The active key with this hash and whether its Organization's deletion is pending, in one transaction; null when
 * there is no such key (unknown, revoked, or purged with its Organization).
 */
export async function lookUpKey(
  db: Db,
  keyHash: string,
  at: Date = new Date(),
): Promise<{ key: Principal; pending: boolean } | null> {
  return db.tx("none", async (q) => {
    const key = await findActiveKey(q, keyHash, at);
    if (key === null) return null;
    // Slice 18b: in the same transaction, scoped to the key's own Organization (and to nothing else), whether its
    // deletion is pending.
    await q.query("SELECT set_config('app.tenant_id', $1, true)", [key.organizationId]);
    return { key, pending: (await pendingDeletion(q)) !== null };
  });
}

/**
 * True while the key with this hash would still pass `requireKey` on a route closed during a deletion: it exists, is
 * not revoked, and its Organization is not pending deletion. A long-lived response (a live stream) asks it again.
 */
export async function keyStillValid(db: Db, keyHash: string, at: Date = new Date()): Promise<boolean> {
  const found = await lookUpKey(db, keyHash, at);
  return found !== null && !found.pending;
}

export interface RequireKeyOptions {
  /**
   * Slice 18b: the route stays open to a key of an Organization whose deletion is pending (the deletion status, its
   * cancellation, the export). Default false: such a key is refused with 403 `organization-deletion-pending`.
   */
  duringDeletion?: boolean;
}

/**
 * Requires a key of the given kind in `Authorization: Bearer <key>`.
 * No header, a malformed, unknown or revoked key: 401 (one answer for all, so that it does not say
 * whether a key exists). A key of an Organization whose deletion is pending, of either kind: 403
 * `organization-deletion-pending`, unless the route allows it (`duringDeletion`). A valid key of the other kind: 403.
 */
export function requireKey<K extends KeyKind>(
  db: Db,
  kind: K,
  options: RequireKeyOptions = {},
): MiddlewareHandler<{ Variables: { principal: PrincipalOf<K> } }> {
  /** The whole decision for this request. `touch`: whether it counts as use of the session. */
  async function decide(c: Context, touch: boolean): Promise<{ principal: Principal } | { refused: KeyRefusal }> {
    const presented = presentedKey(c);
    // Slice 24a: an admin route also takes a member's session token, with the Organization it acts in.
    if (kind === "admin" && presented !== undefined && SESSION_TOKEN_PATTERN.test(presented)) {
      const outcome = await authorizeMember(db, presented, c.req.header(ORGANIZATION_HEADER), options, now(c), touch);
      if (typeof outcome === "string") return { refused: outcome };
      // Slice 24c1: a Viewer reads and changes nothing, on every admin route, by this one gate.
      if (outcome.role === "viewer" && c.req.method !== "GET" && c.req.method !== "HEAD")
        return { refused: "forbidden" };
      // Slice 26a: a member without an Organization-wide role reaches one App at a time, by its grant.
      let heldAdmin = false;
      if (outcome.role === "member") {
        const refused = await memberAppGate(db, outcome, c.req.param("appId"), c.req.method, c.req.path);
        if (refused === "refused") return { refused: "forbidden" };
        heldAdmin = refused === "admin";
      }
      const requirePasskeys = (c.var as { requirePasskeys?: boolean }).requirePasskeys === true;
      if (requirePasskeys && (outcome.role === "owner" || outcome.role === "admin" || heldAdmin))
        outcome.passkeyOnly = true;
      return { principal: outcome };
    }
    // A key that is not well formed cannot exist: answer without asking the database.
    if (presented === undefined || parseKey(presented) === null) return { refused: "unauthorized" };

    const found = await lookUpKey(db, hashKey(presented), now(c));
    if (found === null) return { refused: "unauthorized" };
    const { key } = found;
    if (found.pending && options.duringDeletion !== true) return { refused: "organization-deletion-pending" };
    if (key.kind !== kind) return { refused: "forbidden" };
    // Slice 26g: an admin key made for one App is held to its grant like a Member with an admin grant on it.
    if (key.kind === "admin" && key.role === "member") {
      const refused = await memberAppGate(db, key, c.req.param("appId"), c.req.method, c.req.path);
      if (refused === "refused") return { refused: "forbidden" };
    }
    return { principal: key };
  }

  return createMiddleware<{ Variables: { principal: PrincipalOf<K> } }>(async (c, next) => {
    const first = await decide(c, true);
    if ("refused" in first) return problem(c, first.refused);
    c.set("principal", first.principal as PrincipalOf<K>);
    if (first.principal.kind === "admin") {
      const { role } = first.principal;
      (c as unknown as Context<AppEnv>).set("stillAllowed", async () => {
        const again = await decide(c, false);
        if ("refused" in again) return again.refused;
        // Another role than the one the request was let in with: what was checked on the way in no longer holds.
        return again.principal.kind === "admin" && again.principal.role === role ? null : "forbidden";
      });
    }
    return next();
  });
}

// --- Slice 24a: members ------------------------------------------------------------------------------------------

/** The clock of the request: what the app was given (`c.var.now`), else the system clock. */
function now(c: Context): Date {
  const clock = (c.var as { now?: (() => Date) | undefined }).now;
  return clock === undefined ? new Date() : clock();
}

type MemberRefusal = "unauthorized" | "organization-required" | "forbidden" | "organization-deletion-pending";
/** Why `requireKey` refuses a request. */
type KeyRefusal = MemberRefusal;

/**
 * The principal of a member acting in the Organization named by `organizationHeader`, or why not: no live session
 * (401, one answer for unknown, ended and revoked tokens), no well-formed Organization id (400), not a member of it
 * (403, the same for an Organization that does not exist), or its deletion is pending (403, unless the route allows it).
 */
export async function authorizeMember(
  db: Db,
  token: string,
  organizationHeader: string | undefined,
  options: RequireKeyOptions,
  at: Date,
  touch = true,
): Promise<PrincipalOf<"admin"> | MemberRefusal> {
  const session = await findSession(db, hashKey(token), at, touch);
  if (session === null) return "unauthorized";
  const organizationId = organizationHeader?.trim() ?? "";
  if (!ID_PATTERNS.org.test(organizationId)) return "organization-required";
  const standing = await memberStanding(db, session, organizationId);
  if (standing === null) return "forbidden";
  if (standing.pending && options.duringDeletion !== true) return "organization-deletion-pending";
  return {
    kind: "admin",
    organizationId,
    actor: { kind: "user", userId: session.userId },
    actorId: session.userId,
    role: standing.role,
    sessionId: session.sessionId,
  };
}

/**
 * The App-keyed read routes a Member reaches by grants (slice 26c): lists and details of these resources, and the current
 * Rules of Engagement without other Apps' targets and without the contacts (slice 26i). Each handler filters.
 */
const SCOPED_READ_PATHS =
  /^\/v1\/(?:(?:incidents|findings|targets)(?:\/[a-z0-9_]+)?|containments|allowlist|alert-channels|rules-of-engagement\/current|switches|campaigns(?:\/[a-z0-9_]+(?:\/(?:requests|findings|report))?)?)\/?$/;

/**
 * Slice 26e: the writes on those resources a Member with an admin grant may make: acknowledge or resolve an Incident,
 * reopen a Finding, lift a Containment. The handler then checks the grant on the row's own App (`appAccess`).
 */
const SCOPED_WRITE_ROUTES: ReadonlyArray<readonly [string, RegExp]> = [
  ["PATCH", /^\/v1\/incidents\/[a-z0-9_]+\/?$/],
  ["POST", /^\/v1\/findings\/[a-z0-9_]+\/reopen\/?$/],
  ["POST", /^\/v1\/containments\/[a-z0-9_]+\/lift\/?$/],
  // Slice 26f1: the allowlist entries of an App the Member administers.
  ["POST", /^\/v1\/allowlist\/?$/],
  ["DELETE", /^\/v1\/allowlist\/[a-z0-9_]+\/?$/],
  // Slice 26f2: the alert channels of an App the Member administers.
  ["POST", /^\/v1\/alert-channels\/?$/],
  ["DELETE", /^\/v1\/alert-channels\/[a-z0-9_]+\/?$/],
  ["POST", /^\/v1\/alert-channels\/[a-z0-9_]+\/test\/?$/],
  ["POST", /^\/v1\/alert-channels\/[a-z0-9_]+\/recipients\/[a-z0-9_]+\/resend\/?$/],
  // Slice 26f3: the targets and Campaigns of an App the Member administers. The Rules of Engagement stay closed.
  ["POST", /^\/v1\/targets\/?$/],
  ["DELETE", /^\/v1\/targets\/[a-z0-9_]+\/?$/],
  ["POST", /^\/v1\/targets\/[a-z0-9_]+\/verify\/?$/],
  ["POST", /^\/v1\/campaigns\/?$/],
  ["POST", /^\/v1\/campaigns\/[a-z0-9_]+\/stop\/?$/],
];

/**
 * Slice 26a: what a member whose Organization-wide role is `member` may do on this request. Closed unless the request
 * is the list of Apps (the handler lists the granted ones), reads their own Organization's name, or is under `/v1/apps/:appId` with a grant on that App: a
 * viewer grant reads (GET, HEAD), an admin grant also writes, and deleting the App itself stays with the Organization's
 * Owner and Admin. `"viewer"` and `"admin"` are the grant that opened the request; `"refused"` is a 403.
 */
export async function memberAppGate(
  db: Db,
  principal: PrincipalOf<"admin">,
  appId: string | undefined,
  method: string,
  path: string,
): Promise<"refused" | "list" | "viewer" | "admin"> {
  const reads = method === "GET" || method === "HEAD";
  if (appId === undefined) {
    if (!reads) {
      // Slice 26e: a write of the list above needs an admin grant somewhere; the row's own App is checked by the handler.
      if (!SCOPED_WRITE_ROUTES.some(([verb, pattern]) => verb === method && pattern.test(path))) return "refused";
      const admin = await db.tx({ organizationId: principal.organizationId }, (q) =>
        hasAdminGrant(q, principal.actorId),
      );
      return admin ? "admin" : "refused";
    }
    if (path === "/v1/apps") return "list";
    // Slice 26i: the id, name and creation time of their own Organization, which the Console reads for every page.
    if (path === "/v1/organization") return "list";
    // Slice 26c: the read routes of Incidents, Findings and Containments open to a Member with any grant. The handlers
    // filter to the granted Apps (`grantedAppIds`); every write and every other route stays closed.
    if (!SCOPED_READ_PATHS.test(path)) return "refused";
    const granted = await db.tx({ organizationId: principal.organizationId }, (q) =>
      grantedAppIds(q, principal.actorId),
    );
    return granted.length === 0 ? "refused" : "viewer";
  }
  if (!ID_PATTERNS.app.test(appId)) return "refused";
  const role = await db.tx({ organizationId: principal.organizationId }, (q) => grantRole(q, principal.actorId, appId));
  if (role === null) return "refused";
  if (role === "viewer" && !reads) return "refused";
  if (method === "DELETE" && path === `/v1/apps/${appId}`) return "refused";
  return role;
}

/**
 * Slice 24c1: behind `requireKey(db, "admin")`, requires an Owner acting as a signed-in member. Managing members is a
 * person's act: an admin key, an Admin and a Viewer are refused (403).
 */
export const requireOwner = createMiddleware<{ Variables: { principal: PrincipalOf<"admin"> } }>(async (c, next) => {
  if (c.var.principal.role !== "owner") return problem(c, "forbidden");
  return next();
});

/**
 * Slice 24b: behind `requireKey(db, "admin")`, requires a member's session to have stepped up (a passkey assertion or a
 * fresh email code) in the last ten minutes, by the request's clock: 403 `step-up-required` otherwise. An admin key is a
 * machine credential and passes: the gate asks a person to prove they are present.
 */
export const requireStepUp = (db: Db) =>
  createMiddleware<{ Variables: { principal: PrincipalOf<"admin"> } }>(async (c, next) => {
    if (!(await steppedUp(db, c.var.principal, now(c)))) return problem(c, "step-up-required");
    return next();
  });

/**
 * Slice 24b2: whether the principal may do a sensitive act now: an admin key always (a machine credential), a member
 * only within ten minutes of their session's last step-up. For a route that asks only for some of its requests (a
 * Policy publish asks when it promotes a Rule to enforce).
 */
export async function steppedUp(db: Db, principal: PrincipalOf<"admin">, at: Date): Promise<boolean> {
  if (principal.actor.kind !== "user") return true;
  if (principal.sessionId === undefined) return false;
  return sessionSteppedUp(
    db,
    principal.sessionId,
    at,
    AUTH_LIMITS.stepUpSeconds,
    principal.passkeyOnly === true ? "passkey" : undefined,
  );
}

/** Whether the user is a member of the Organization, and whether its deletion is pending; null when not a member. */
async function memberStanding(
  db: Db,
  session: SessionUser,
  organizationId: string,
): Promise<{ pending: boolean; role: MemberRole } | null> {
  return db.tx({ organizationId }, async (q) => {
    const role = await memberRole(q, organizationId, session.userId);
    if (role === null) return null;
    return { pending: (await pendingDeletion(q)) !== null, role };
  });
}

/**
 * True while the credential of a long-lived response (a live stream) would still pass `requireKey(db, "admin")` for
 * its Organization: the admin key is not revoked, or the session has not ended and its user is still a member; and the
 * Organization's deletion is not pending. Slice 26a: for a member whose role is `member`, also that the App has a grant
 * for them (`appId`; none given is not authorized).
 */
export async function stillAuthorized(
  db: Db,
  credential: string,
  organizationId: string,
  at: Date = new Date(),
  appId?: string,
): Promise<boolean> {
  if (SESSION_TOKEN_PATTERN.test(credential)) {
    // A re-check is not use: the session still ends twelve hours after the member's last request.
    const outcome = await authorizeMember(db, credential, organizationId, {}, at, false);
    if (typeof outcome === "string") return false;
    // Slice 26a: a member without an Organization-wide role stays authorized only while the App is granted to them.
    if (outcome.role === "member") {
      if (appId === undefined) return false;
      return (await db.tx({ organizationId }, (q) => grantRole(q, outcome.actorId, appId))) !== null;
    }
    return true;
  }
  return keyStillValid(db, hashKey(credential), at);
}

/**
 * Slice 26c: the Apps whose rows this principal may read on the App-keyed routes: `null` for everyone with an
 * Organization-wide role (no restriction), the granted App ids (possibly none) for a `member`.
 */
export async function appScope(q: Queryable, principal: PrincipalOf<"admin">): Promise<string[] | null> {
  return principal.role === "member" ? grantedAppIds(q, principal.actorId) : null;
}

/** `appScope`'s answer as a filter to spread into a list query: nothing for no restriction, `appIds` otherwise. */
export function scopeOf(scope: string[] | null): { appIds?: string[] } {
  return scope === null ? {} : { appIds: scope };
}

/**
 * Slice 26e: whether this principal may act on a row of `appId` that its transaction can see: "ok" for everyone with an
 * Organization-wide role and for a Member with a grant that allows it (`write` needs an admin grant), "forbidden" for a
 * Member who may read the App but not write, "hidden" for a Member with no grant on it (the row does not exist for them).
 */
export async function appAccess(
  q: Queryable,
  principal: PrincipalOf<"admin">,
  appId: string,
  need: "read" | "write",
): Promise<"ok" | "forbidden" | "hidden"> {
  if (principal.role !== "member") return "ok";
  const role = await grantRole(q, principal.actorId, appId);
  if (role === null) return "hidden";
  return need === "write" && role !== "admin" ? "forbidden" : "ok";
}
