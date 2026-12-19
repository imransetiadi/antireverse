import { randomBytes } from "node:crypto";
import {
  AUTH_LIMITS,
  type AuditAction,
  type AuditTargetKind,
  ID_PATTERNS,
  type PasskeyRegistrationOptions,
  type PasskeySignInOptions,
  PasskeySignInRequestSchema,
  type PasskeysResponse,
  RegisterPasskeyRequestSchema,
  type RegisterPasskeyResponse,
  SESSION_TOKEN_PATTERN,
  type SessionResponse,
  StepUpAssertionRequestSchema,
  StepUpCodeRequestSchema,
  type StepUpOptions,
} from "@antireverse/protocol";
import { generateEmailCode, hashKey } from "@antireverse/protocol/server";
import type { Context } from "hono";
import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { audit, requestIdOf } from "../audit.ts";
import { type AppEnv, presentedKey } from "../auth/authenticate.ts";
import {
  addPasskey,
  consumeChallenge,
  consumeLoginChallenge,
  findCredential,
  issueChallenge,
  issueLoginChallenge,
  listPasskeys,
  type PasskeyRow,
  removePasskey,
  useCredential,
} from "../auth/passkeys.ts";
import {
  consumeCode,
  createSession,
  findSession,
  findUser,
  issueCode,
  markSteppedUp,
  type SessionUser,
  sessionSteppedUp,
  userMemberships,
} from "../auth/sessions.ts";
import type { SignInDeps } from "../auth/sign-in.ts";
import { logSignInRefused } from "../auth/sign-in-failure.ts";
import { clientChallenge, verifyAssertion, verifyRegistration } from "../auth/webauthn.ts";
import { limitBody } from "../body.ts";
import type { Db } from "../db/db.ts";
import { consoleLogger, type Logger, redacting } from "../log.ts";
import { addressPrefix } from "../prefix.ts";
import { problem } from "../problem.ts";
import { validateJson } from "../validate.ts";
import { signInClient } from "./accounts.ts";
import type { ClientAddress } from "./beacon.ts";

/** Slice 24g: challenges one client network may ask for in the window (the challenge lives as long). */
const LOGIN_CHALLENGES_PER_CLIENT = 30;
const LOGIN_CHALLENGE_WINDOW_MS = 5 * 60_000;

// Slice 24b: a member's passkeys and step-up. These routes act for the signed-in person, not for an Organization: they
// take the session token alone. Each change is written into the chain of every Organization the member belongs to, by
// the user, naming the passkey's id and the method, never credential material.

/** What the relying party needs: the domain credentials bind to, the origin the browser is on, a display name. */
export interface WebAuthnConfig {
  rpId: string;
  origin: string;
  rpName: string;
}

/** Reads `AR_WEBAUTHN_RP_ID` and `AR_WEBAUTHN_ORIGIN` (and `AR_WEBAUTHN_RP_NAME`); undefined unless both are set. */
export function readWebAuthnConfig(env: NodeJS.ProcessEnv): WebAuthnConfig | undefined {
  const rpId = env.AR_WEBAUTHN_RP_ID?.trim();
  const origin = env.AR_WEBAUTHN_ORIGIN?.trim();
  if (!rpId || !origin) return undefined;
  return { rpId, origin, rpName: env.AR_WEBAUTHN_RP_NAME?.trim() || "Airverse" };
}

type SessionEnv = AppEnv & { Variables: { session: SessionUser } };

const wire = (row: PasskeyRow): PasskeysResponse["passkeys"][number] => ({
  id: row.id,
  name: row.name,
  created_at: row.createdAt.toISOString(),
  last_used_at: row.lastUsedAt?.toISOString() ?? null,
});

const newChallenge = (): string => randomBytes(32).toString("base64url");

export function passkeyRoutes(deps: {
  db: Db;
  now?: (() => Date) | undefined;
  webauthn?: WebAuthnConfig | undefined;
  signIn?: SignInDeps | undefined;
  clientAddress?: ClientAddress | undefined;
  logger?: Logger | undefined;
  /** Slice 24e: see `AppDeps.requirePasskeys`. */
  requirePasskeys?: boolean | undefined;
}): Hono<AppEnv> {
  const { db, webauthn } = deps;
  const now = deps.now ?? (() => new Date());
  const sink = deps.signIn?.sink;
  const logger = redacting(deps.logger ?? consoleLogger);
  const clientAddress = deps.clientAddress ?? (() => undefined);
  const routes = new Hono<AppEnv>();

  const requireSession = createMiddleware<SessionEnv>(async (c, next) => {
    const token = presentedKey(c);
    if (token === undefined || !SESSION_TOKEN_PATTERN.test(token)) return problem(c, "unauthorized");
    const session = await findSession(db, hashKey(token), now());
    if (session === null) return problem(c, "unauthorized");
    c.set("session", session);
    return next();
  });

  // Changing what proves a person is present must itself be proven: otherwise a stolen session token registers its own
  // passkey and steps up with it. A member with no passkey confirms by email code, which the thief cannot read.
  // Slice 24e: where passkeys are required, an Owner or Admin (of any Organization) confirms removing one with a
  // passkey; adding the first one may be confirmed by a code, since there is nothing else to confirm with yet.
  // Without a relying party there is no passkey to require: the flag is ignored rather than locking everyone out.
  const requirePasskeys = deps.requirePasskeys === true && webauthn !== undefined;
  const isPrivileged = async (userId: string): Promise<boolean> =>
    requirePasskeys && (await userMemberships(db, userId)).some((m) => m.role === "owner" || m.role === "admin");

  // `strict`: a passkey step-up whenever the member is privileged. `adding`: only once they already have a passkey, so
  // that a code that was good for the first one cannot enrol a second (a thief's) within its ten minutes.
  const freshStepUp = (mode: "any" | "adding" | "strict") =>
    createMiddleware<SessionEnv>(async (c, next) => {
      const { sessionId, userId } = c.var.session;
      const privileged = mode !== "any" && (await isPrivileged(userId));
      const needsPasskey = privileged && (mode === "strict" || (await listPasskeys(db, userId)).length > 0);
      const method = needsPasskey ? "passkey" : undefined;
      if (!(await sessionSteppedUp(db, sessionId, now(), AUTH_LIMITS.stepUpSeconds, method)))
        return problem(c, "step-up-required");
      return next();
    });
  const requireFreshStepUp = freshStepUp("adding");
  const requireStrictStepUp = freshStepUp("strict");

  /** One entry in the chain of each Organization the user belongs to. */
  async function record(
    c: Context<SessionEnv>,
    action: AuditAction,
    target: { kind: AuditTargetKind; id: string },
    summary: string,
    at: Date,
  ): Promise<void> {
    const { userId } = c.var.session;
    for (const membership of await userMemberships(db, userId)) {
      await db.tx({ organizationId: membership.id }, (q) =>
        audit(
          q,
          { organizationId: membership.id, kind: "user", userId, requestId: requestIdOf(c), reason: undefined },
          { action, target, summary, at },
        ),
      );
    }
  }

  routes.get("/v1/me/passkeys", requireSession, async (c) => {
    const { userId } = c.var.session;
    const rows = await listPasskeys(db, userId);
    return c.json({ passkeys: rows.map(wire), required: await isPrivileged(userId) } satisfies PasskeysResponse);
  });

  routes.post("/v1/me/passkeys/options", requireSession, requireFreshStepUp, async (c) => {
    if (webauthn === undefined) return problem(c, "passkeys-unavailable");
    const { userId, email } = c.var.session;
    const challenge = newChallenge();
    await issueChallenge(db, userId, "register", challenge, now());
    const existing = await listPasskeys(db, userId);
    return c.json({
      challenge,
      rp: { id: webauthn.rpId, name: webauthn.rpName },
      user: { id: Buffer.from(userId, "utf8").toString("base64url"), name: email, display_name: email },
      exclude_credentials: existing.map((row) => row.credentialId),
    } satisfies PasskeyRegistrationOptions);
  });

  routes.post(
    "/v1/me/passkeys",
    requireSession,
    requireFreshStepUp,
    limitBody(),
    validateJson(RegisterPasskeyRequestSchema),
    async (c) => {
      if (webauthn === undefined) return problem(c, "passkeys-unavailable");
      const { userId } = c.var.session;
      const body = c.req.valid("json");
      const at = now();
      const challenge = clientChallenge(body.client_data_json);
      if (challenge === null || !(await consumeChallenge(db, userId, "register", challenge, at))) {
        return problem(c, "passkey-refused");
      }
      const verified = verifyRegistration(
        { clientDataJSON: body.client_data_json, attestationObject: body.attestation_object },
        { challenge, origin: webauthn.origin, rpId: webauthn.rpId },
      );
      if (!verified.ok || verified.credentialId !== body.id) return problem(c, "passkey-refused");
      const added = await addPasskey(db, {
        userId,
        credentialId: verified.credentialId,
        publicKey: verified.publicKey,
        signCount: verified.signCount,
        name: body.name,
        at,
      });
      if (added.outcome !== "added") {
        return problem(c, "conflict", undefined, added.outcome === "duplicate" ? "passkey-exists" : "passkey-limit");
      }
      await record(
        c,
        "passkey.add",
        { kind: "passkey", id: added.id },
        `The user ${userId} registered the passkey ${added.id} named "${body.name}".`,
        at,
      );
      const row = (await listPasskeys(db, userId)).find((item) => item.id === added.id);
      if (row === undefined) return problem(c, "not-found");
      return c.json({ passkey: wire(row) } satisfies RegisterPasskeyResponse, 201);
    },
  );

  routes.delete("/v1/me/passkeys/:id", requireSession, requireStrictStepUp, async (c) => {
    const id = c.req.param("id");
    if (!ID_PATTERNS.pk.test(id)) return problem(c, "not-found");
    const { userId } = c.var.session;
    if (!(await removePasskey(db, userId, id))) return problem(c, "not-found");
    await record(c, "passkey.remove", { kind: "passkey", id }, `The user ${userId} removed the passkey ${id}.`, now());
    return c.body(null, 204);
  });

  // Slice 24g: signing in with a discoverable passkey. The person is not known yet: the challenge is anyone's, single
  // use; the assertion must carry user verification and the user handle that names the credential's owner. Every
  // failure is one answer.
  // One client network gets few challenges per window, so that one client cannot fill the table for everyone.
  const asked = new Map<string, number[]>();
  const clientAsked = (c: Context, at: Date): boolean => {
    const key = signInClient(c, clientAddress);
    const since = at.getTime() - LOGIN_CHALLENGE_WINDOW_MS;
    if (asked.size > 10_000) {
      for (const [k, times] of asked) if ((times.at(-1) ?? 0) <= since) asked.delete(k);
      if (asked.size > 10_000) asked.clear();
    }
    const recent = (asked.get(key) ?? []).filter((time) => time > since);
    if (recent.length >= LOGIN_CHALLENGES_PER_CLIENT) {
      asked.set(key, recent);
      return false;
    }
    recent.push(at.getTime());
    asked.set(key, recent);
    return true;
  };

  routes.post("/v1/auth/passkey/options", async (c) => {
    if (webauthn === undefined) return problem(c, "passkeys-unavailable");
    if (!clientAsked(c, now())) {
      c.header("Retry-After", "300");
      return problem(c, "too-many-passkey-challenges");
    }
    const challenge = newChallenge();
    if (!(await issueLoginChallenge(db, challenge, now()))) {
      c.header("Retry-After", "60");
      return problem(c, "too-many-sign-in-codes-today");
    }
    return c.json({ challenge, rp_id: webauthn.rpId } satisfies PasskeySignInOptions);
  });

  routes.post("/v1/auth/passkey/verify", limitBody(), validateJson(PasskeySignInRequestSchema), async (c) => {
    if (webauthn === undefined) return problem(c, "passkeys-unavailable");
    const refused = (context: Context) => {
      logSignInRefused(logger, "passkey", signInClient(context, clientAddress));
      return problem(context, "sign-in-failed");
    };
    const body = c.req.valid("json");
    const at = now();
    const challenge = clientChallenge(body.client_data_json);
    if (challenge === null || !(await consumeLoginChallenge(db, challenge, at))) return refused(c);
    const userId = Buffer.from(body.user_handle, "base64url").toString("utf8");
    if (!ID_PATTERNS.usr.test(userId)) return refused(c);
    const credential = await findCredential(db, userId, body.id);
    if (credential === null) return refused(c);
    const verified = verifyAssertion(
      { clientDataJSON: body.client_data_json, authenticatorData: body.authenticator_data, signature: body.signature },
      {
        challenge,
        origin: webauthn.origin,
        rpId: webauthn.rpId,
        publicKey: credential.publicKey,
        signCount: credential.signCount,
        userVerification: true,
      },
    );
    if (!verified.ok) return refused(c);
    const used = await useCredential(db, {
      userId,
      id: credential.id,
      oldCount: credential.signCount,
      newCount: verified.signCount,
      at,
    });
    if (!used) return refused(c);
    const user = await findUser(db, userId);
    if (user === null) return refused(c);
    const session = await createSession(db, userId, at);
    for (const membership of await userMemberships(db, userId)) {
      await db.tx({ organizationId: membership.id }, (q) =>
        audit(
          q,
          { organizationId: membership.id, kind: "user", userId, requestId: requestIdOf(c), reason: undefined },
          {
            action: "user.sign_in",
            target: { kind: "organization", id: membership.id },
            summary: `The user ${userId} signed in with a passkey (${credential.id}).`,
            at,
          },
        ),
      );
    }
    return c.json({
      session: { token: session.token, expires_at: session.expiresAt.toISOString() },
      user: { id: userId, email: user.email },
    } satisfies SessionResponse);
  });

  // Step-up by passkey: options, then the assertion.
  routes.post("/v1/me/step-up/options", requireSession, async (c) => {
    const { userId } = c.var.session;
    const challenge = newChallenge();
    await issueChallenge(db, userId, "step-up", challenge, now());
    const passkeys = webauthn === undefined ? [] : await listPasskeys(db, userId);
    return c.json({
      challenge,
      rp_id: webauthn?.rpId ?? "",
      allow_credentials: passkeys.map((row) => row.credentialId),
    } satisfies StepUpOptions);
  });

  routes.post("/v1/me/step-up", requireSession, limitBody(), validateJson(StepUpAssertionRequestSchema), async (c) => {
    if (webauthn === undefined) return problem(c, "passkeys-unavailable");
    const { userId, sessionId } = c.var.session;
    const body = c.req.valid("json");
    const at = now();
    const challenge = clientChallenge(body.client_data_json);
    if (challenge === null || !(await consumeChallenge(db, userId, "step-up", challenge, at))) {
      return problem(c, "passkey-refused");
    }
    const credential = await findCredential(db, userId, body.id);
    if (credential === null) return problem(c, "passkey-refused");
    const verified = verifyAssertion(
      { clientDataJSON: body.client_data_json, authenticatorData: body.authenticator_data, signature: body.signature },
      {
        challenge,
        origin: webauthn.origin,
        rpId: webauthn.rpId,
        publicKey: credential.publicKey,
        signCount: credential.signCount,
      },
    );
    if (!verified.ok) return problem(c, "passkey-refused");
    const used = await useCredential(db, {
      userId,
      id: credential.id,
      oldCount: credential.signCount,
      newCount: verified.signCount,
      at,
    });
    if (!used) return problem(c, "passkey-refused");
    await markSteppedUp(db, sessionId, at, "passkey");
    await record(
      c,
      "session.step_up",
      { kind: "session", id: sessionId },
      `The user ${userId} confirmed with a passkey (${credential.id}) in the session ${sessionId}.`,
      at,
    );
    return c.body(null, 204);
  });

  // Slice 24e: where passkeys are required, a code is for adding a first passkey only: once an Owner or Admin has one,
  // the passkey is the step-up.
  const codeRefused = async (userId: string): Promise<boolean> =>
    (await isPrivileged(userId)) && (await listPasskeys(db, userId)).length > 0;

  // Step-up by email code, for a member with no passkey (or without one at hand).
  routes.post("/v1/me/step-up/code/start", requireSession, async (c) => {
    if (sink === undefined) return problem(c, "sign-in-unavailable");
    if (await codeRefused(c.var.session.userId)) return problem(c, "passkey-required");
    const { email } = c.var.session;
    const code = generateEmailCode();
    const peer = deps.clientAddress?.(c);
    const outcome = await issueCode(db, {
      email,
      code,
      at: now(),
      client: addressPrefix(peer) ?? "unknown",
      codesPerDay: deps.signIn?.codesPerDay ?? AUTH_LIMITS.codesPerDayDefault,
      codesPerAddressPerDay: deps.signIn?.codesPerAddressPerDay ?? AUTH_LIMITS.codesPerAddressPerDayDefault,
      codesPerClientPerDay: deps.signIn?.codesPerClientPerDay ?? AUTH_LIMITS.codesPerClientPerDayDefault,
    });
    if (outcome === "address-limit") {
      c.header("Retry-After", "3600");
      return problem(c, "too-many-sign-in-codes");
    }
    if (outcome !== "issued") {
      c.header("Retry-After", "86400");
      return problem(c, "too-many-sign-in-codes-today");
    }
    sink.send(email, code);
    return c.body(null, 202);
  });

  routes.post("/v1/me/step-up/code", requireSession, limitBody(), validateJson(StepUpCodeRequestSchema), async (c) => {
    const { userId, sessionId, email } = c.var.session;
    if (await codeRefused(userId)) return problem(c, "passkey-required");
    const at = now();
    const spent = await consumeCode(db, { email, code: c.req.valid("json").code, at });
    if (spent === null || spent.userId !== userId) return problem(c, "sign-in-failed");
    await markSteppedUp(db, sessionId, at, "code");
    await record(
      c,
      "session.step_up",
      { kind: "session", id: sessionId },
      `The user ${userId} confirmed with an email code in the session ${sessionId}.`,
      at,
    );
    return c.body(null, 204);
  });

  return routes;
}
