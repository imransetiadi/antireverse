import {
  type AuthorizeRequest,
  AuthorizeRequestSchema,
  type AuthorizeResult,
  type AuthorizeStartRequest,
  AuthorizeStartRequestSchema,
  authorizeStart,
  authorizeTest,
  readWith,
  TARGET_LIMITS,
  type Target,
} from "@antireverse/protocol";
import type { Db, Queryable } from "../db/db.ts";
import { currentVersion } from "../stores/rules-of-engagement.ts";
import { listTargets } from "../stores/targets.ts";

// The authorization check every future test must pass (slice 14, D-069; slice 15 calls it before any traffic). It
// loads the Organization's targets and current signed Rules of Engagement in one transaction of that Organization
// (row-level security: another Organization's rows are invisible) and applies the protocol's pure `authorizeTest`.
// Freshness is always judged by the API's clock, never by a time the caller supplies (review F6). Nothing is started
// or recorded.

/** What slice 15 asks about: a test of `host` at `path` with `intensity`, now. A supplied `at` is ignored. */
export type AuthorizeTarget = Omit<AuthorizeRequest, "at"> & { at?: string };

/** What a Campaign's start asks about (slice 50, D-371): `host` with `intensity`, now. It has no path. */
export type AuthorizeStartTarget = Omit<AuthorizeStartRequest, "at">;

/** `authorize(organizationId, request)`: may this test run now? */
export interface Authorize {
  (organizationId: string, request: AuthorizeTarget): Promise<AuthorizeResult>;
  /**
   * May a Campaign against `host` start now (slice 50, D-371)? Every rule of `authorize` except the excluded paths:
   * the start is not a request. It allows no request: each one, the well-known file's included, is asked about with
   * its own path through `authorize` itself. A separate, named call, so that leaving a path out of a request can
   * never be read as asking about a start.
   */
  start(organizationId: string, request: AuthorizeStartTarget): Promise<AuthorizeResult>;
}

const MALFORMED = "An authorization request needs a host, a path starting with / and an intensity.";
const MALFORMED_START = "An authorization of a start needs a host and an intensity.";

/**
 * The check at an explicit time: the window is judged at `request.at`, freshness at `freshAt` (the API's clock). For
 * the dry check, which may ask about a test later in the week. Throws a TypeError for a malformed request.
 */
export async function evaluateAuthorization(
  db: Db,
  organizationId: string,
  request: AuthorizeRequest,
  freshAt: Date,
): Promise<AuthorizeResult> {
  const parsed = readWith(AuthorizeRequestSchema, request);
  if (!parsed.success) throw new TypeError(MALFORMED);
  const state = await db.tx({ organizationId }, async (q) => ({
    targets: await listTargets(q),
    current: await currentVersion(q),
  }));
  return authorizeTest(state, parsed.data, { freshAt: freshAt.toISOString() });
}

/**
 * The start of a Campaign inside the caller's transaction, for the claim itself: what is judged here is what the
 * claim commits on (slice 50, D-377). As `evaluateStartAuthorization` otherwise.
 */
export async function evaluateStartAuthorizationIn(
  q: Queryable,
  request: AuthorizeStartRequest,
  freshAt: Date,
): Promise<AuthorizeResult> {
  const parsed = readWith(AuthorizeStartRequestSchema, request);
  if (!parsed.success) throw new TypeError(MALFORMED_START);
  const state = { targets: await listTargets(q), current: await currentVersion(q) };
  return authorizeStart(state, parsed.data, { freshAt: freshAt.toISOString() });
}

/**
 * The start of a Campaign at an explicit time, as `evaluateAuthorization` judges a request: the window at
 * `request.at`, freshness at `freshAt` (the API's clock). Throws a TypeError for a malformed request.
 */
export async function evaluateStartAuthorization(
  db: Db,
  organizationId: string,
  request: AuthorizeStartRequest,
  freshAt: Date,
): Promise<AuthorizeResult> {
  return db.tx({ organizationId }, (q) => evaluateStartAuthorizationIn(q, request, freshAt));
}

/**
 * The API's `authorize` on `db` for slice 15: the test is judged at the API's clock (`now`) for both freshness and
 * the window; a caller-supplied `at` is ignored. A malformed request throws a TypeError, so a caller bug never turns
 * into traffic. `authorize.start` judges a Campaign's start the same way, without a path (slice 50).
 */
export function createAuthorize(deps: { db: Db; now?: (() => Date) | undefined }): Authorize {
  const now = deps.now ?? (() => new Date());
  const authorize = (organizationId: string, request: AuthorizeTarget): Promise<AuthorizeResult> => {
    const at = now();
    const { host, path, intensity } = request ?? ({} as AuthorizeTarget);
    return evaluateAuthorization(deps.db, organizationId, { host, path, intensity, at: at.toISOString() }, at);
  };
  const start = (organizationId: string, request: AuthorizeStartTarget): Promise<AuthorizeResult> => {
    const at = now();
    const { host, intensity } = request ?? ({} as AuthorizeStartTarget);
    return evaluateStartAuthorization(deps.db, organizationId, { host, intensity, at: at.toISOString() }, at);
  };
  return Object.assign(authorize, { start });
}

/**
 * Whether a target counts as verified at `at` for signing, by the same rule as `authorizeTest`: verified, with its
 * last successful ownership check at most `authorizeFreshnessS` before `at` and at most `authorizeClockSkewS`
 * after it.
 */
export function freshlyVerified(target: Pick<Target, "status" | "verified_at">, at: Date): boolean {
  if (target.status !== "verified" || target.verified_at === null) return false;
  const verified = Date.parse(target.verified_at);
  const time = at.getTime();
  return (
    Number.isFinite(verified) &&
    verified <= time + TARGET_LIMITS.authorizeClockSkewS * 1000 &&
    time - verified <= TARGET_LIMITS.authorizeFreshnessS * 1000
  );
}
