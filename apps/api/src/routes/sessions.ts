import {
  type AuditAction,
  ID_PATTERNS,
  type RevokeOthersResponse,
  type RotateSessionResponse,
  SESSION_TOKEN_PATTERN,
  type SessionsResponse,
} from "@antireverse/protocol";
import { hashKey } from "@antireverse/protocol/server";
import type { Context } from "hono";
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { audit, requestIdOf } from "../audit.ts";
import { type AppEnv, presentedKey } from "../auth/authenticate.ts";
import {
  endOtherSessions,
  endSession,
  findSession,
  listSessions,
  rotateSession,
  type SessionUser,
  userMemberships,
} from "../auth/sessions.ts";
import type { Db } from "../db/db.ts";
import { consoleLogger, redacting } from "../log.ts";
import { problem } from "../problem.ts";

// Slice 24d: a member's own sessions (SC-IAM-05). The routes act for the signed-in person and take the session token
// alone. A person lists their live sessions, ends one or all the others, and replaces the token of the session in use.
// Each change is written into the chain of every Organization the member belongs to, by the user, naming the session
// id, never a token.

type SessionEnv = AppEnv & { Variables: { session: SessionUser } };

export function sessionRoutes(deps: { db: Db; now?: (() => Date) | undefined }): Hono<AppEnv> {
  const { db } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const logger = redacting(consoleLogger);

  const requireSession = createMiddleware<SessionEnv>(async (c, next) => {
    const token = presentedKey(c);
    if (token === undefined || !SESSION_TOKEN_PATTERN.test(token)) return problem(c, "unauthorized");
    const session = await findSession(db, hashKey(token), now());
    if (session === null) return problem(c, "unauthorized");
    c.set("session", session);
    return next();
  });

  async function record(c: Context<SessionEnv>, action: AuditAction, sessionId: string, summary: string, at: Date) {
    const { userId } = c.var.session;
    for (const membership of await userMemberships(db, userId)) {
      await db.tx({ organizationId: membership.id }, (q) =>
        audit(
          q,
          { organizationId: membership.id, kind: "user", userId, requestId: requestIdOf(c), reason: undefined },
          { action, target: { kind: "session", id: sessionId }, summary, at },
        ),
      );
    }
  }

  /**
   * Slice 24h: the session is already ended (or its token replaced) when the audit is written, so a failed write must
   * not turn the answer into an error: the person would see a failure for something that happened. The failure is logged.
   */
  async function recordBestEffort(
    c: Context<SessionEnv>,
    action: AuditAction,
    sessionId: string,
    summary: string,
    at: Date,
  ) {
    try {
      await record(c, action, sessionId, summary, at);
    } catch (error) {
      logger.warn(`session audit write failed action=${action} ${(error as Error)?.name ?? "Error"}`);
    }
  }

  routes.get("/v1/me/sessions", requireSession, async (c) => {
    const { userId, sessionId } = c.var.session;
    const rows = await listSessions(db, userId, now());
    return c.json({
      sessions: rows.map((row) => ({
        id: row.id,
        created_at: row.createdAt.toISOString(),
        last_used_at: row.lastUsedAt.toISOString(),
        expires_at: row.expiresAt.toISOString(),
        current: row.id === sessionId,
      })),
    } satisfies SessionsResponse);
  });

  routes.post("/v1/me/sessions/revoke-others", requireSession, async (c) => {
    const { userId, sessionId } = c.var.session;
    const at = now();
    const revoked = await endOtherSessions(db, userId, sessionId, at);
    if (revoked > 0) {
      await recordBestEffort(
        c,
        "session.revoke_others",
        sessionId,
        `The user ${userId} ended ${revoked} other session(s).`,
        at,
      );
    }
    return c.json({ revoked } satisfies RevokeOthersResponse);
  });

  routes.delete("/v1/me/sessions/:id", requireSession, async (c) => {
    const { userId } = c.var.session;
    const id = c.req.param("id");
    if (!ID_PATTERNS.ses.test(id)) return problem(c, "not-found");
    const at = now();
    if (!(await endSession(db, userId, id, at))) return problem(c, "not-found");
    await recordBestEffort(c, "session.revoke", id, `The user ${userId} ended the session ${id}.`, at);
    return c.body(null, 204);
  });

  routes.post("/v1/me/session/rotate", requireSession, async (c) => {
    const { userId, sessionId } = c.var.session;
    const at = now();
    const rotated = await rotateSession(db, userId, sessionId, presentedKey(c) ?? "", at);
    if (rotated === null) return problem(c, "unauthorized");
    // The new token must reach the person whatever happens to the audit write: the old one is already dead.
    await recordBestEffort(
      c,
      "session.rotate",
      sessionId,
      `The user ${userId} replaced the token of the session ${sessionId}.`,
      at,
    );
    return c.json({
      session: { token: rotated.token, expires_at: rotated.expiresAt.toISOString() },
    } satisfies RotateSessionResponse);
  });

  return routes;
}
