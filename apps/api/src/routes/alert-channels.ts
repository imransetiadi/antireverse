import { createHash, randomBytes } from "node:crypto";
import {
  ALERT_EMAIL_LIMITS,
  type AlertChannel,
  type AlertRecipient,
  ConfirmAlertRecipientRequestSchema,
  type ConfirmAlertRecipientResponse,
  CreateAlertChannelRequestSchema,
  type CreateAlertChannelResponse,
  ID_PATTERNS,
  INCIDENT_LIMITS,
  type ListAlertChannelsResponse,
  type ResendConfirmationResponse,
  type TestAlertChannelResponse,
} from "@antireverse/protocol";
import { generateSigningSecret, newId } from "@antireverse/protocol/server";
import { Hono } from "hono";
import { createWindowLimiter } from "../attestation/limiter.ts";
import { audit, auditActor, quoted } from "../audit.ts";
import { type AppEnv, appAccess, appScope, type PrincipalOf, requireKey, requireStepUp } from "../auth/authenticate.ts";
import { limitBody } from "../body.ts";
import type { Db, Queryable } from "../db/db.ts";
import type { AddressHasher } from "../mail/address-key.ts";
import { capAddress } from "../mail/caps.ts";
import type { ConfirmationMail, Notifier } from "../notify/notifier.ts";
import { checkDestination, LOOKUP_TIMEOUT_MS, type Resolve, resolveWithin } from "../notify/ssrf.ts";
import { problem } from "../problem.ts";
import {
  confirmRecipient,
  countChannels,
  deleteChannel,
  findChannel,
  findRecipient,
  insertChannel,
  insertRecipients,
  listChannels,
  lockOrganization,
  setRecipientToken,
  takeMailCaps,
} from "../stores/alert-channels.ts";
import { findApp } from "../stores/apps.ts";
import { validateJson } from "../validate.ts";

/**
 * Token hashes whose confirmation attempts are counted at once. Beyond it the oldest is forgotten: a 256-bit token
 * cannot be guessed, so the per-token count guards against replaying one link, not against search.
 */
export const CONFIRM_TOKENS_TRACKED = 100_000;

/** SHA-256 hex of a value: how tokens are kept. */
const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");

/** Seconds until the next UTC midnight, when an address's confirmation mails start again. At least 1. */
function untilNextUtcDay(at: Date): number {
  const next = Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), at.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - at.getTime()) / 1_000));
}

export function alertChannelRoutes(deps: {
  db: Db;
  notifier: Notifier;
  resolve: Resolve;
  allowPrivateAlertUrls: boolean;
  /** Whether the service has SMTP settings (slice 06b): without them, no email channel can be created or tested. */
  smtpConfigured: boolean;
  /** Keys the daily counters of confirmation mails and channel creations (HMAC under the server secret). */
  addressHasher: AddressHasher;
  /** Confirmation mails of the whole service per UTC day. Default `ALERT_EMAIL_LIMITS.confirmationMailsPerDay`. */
  confirmationsPerDay?: number;
  /** Bound of the host lookup at creation. Default 5,000 ms. */
  alertLookupTimeoutMs?: number;
  now?: () => Date;
}): Hono<AppEnv> {
  const { db, notifier, resolve, smtpConfigured, addressHasher } = deps;
  const now = deps.now ?? (() => new Date());
  const routes = new Hono<AppEnv>();
  const admin = requireKey(db, "admin");
  // The public confirmation endpoint: one global minute window (the Console calls it from its server, so every
  // caller shares one address), and at most `confirmAttemptsPerToken` attempts per token hash.
  const confirmGlobal = createWindowLimiter({
    limit: ALERT_EMAIL_LIMITS.confirmPerMinute,
    windowMs: 60_000,
    maxKeys: 1,
  });
  const attemptsByToken = new Map<string, number>();
  /** Counts one attempt of the token; false once its attempts are spent. */
  function takeAttempt(tokenHash: string): boolean {
    const used = attemptsByToken.get(tokenHash) ?? 0;
    attemptsByToken.delete(tokenHash);
    attemptsByToken.set(tokenHash, used + 1);
    while (attemptsByToken.size > CONFIRM_TOKENS_TRACKED) {
      const oldest = attemptsByToken.keys().next();
      if (oldest.done) break;
      attemptsByToken.delete(oldest.value);
    }
    return used < ALERT_EMAIL_LIMITS.confirmAttemptsPerToken;
  }

  const confirmationsPerDay = deps.confirmationsPerDay ?? ALERT_EMAIL_LIMITS.confirmationMailsPerDay;

  /**
   * Takes a confirmation mail of the day and, when one was left, gives the recipient a new token (stored as its
   * SHA-256, valid 72 hours). Two groups of daily counters (review F1, F6), keyed with the server secret:
   * - the ones a tenant is told about (`refused`, a 429 on resend): per Organization and address, and per Organization;
   *   they count only this Organization's own use, so the answer reveals nothing of other Organizations;
   * - the silent ones (`silent`: no mail, and the answer is as if sent): per address for all Organizations together,
   *   the address normalised (`capAddress`), and the whole service's mails of the day.
   * The first group is charged even when the second refuses, so that the tenant's count runs the same either way.
   */
  async function issueToken(
    q: Queryable,
    organizationId: string,
    recipient: Pick<AlertRecipient, "id" | "address">,
  ): Promise<{ kind: "sent"; mail: ConfirmationMail } | { kind: "refused" } | { kind: "silent" }> {
    const at = now();
    const address = capAddress(recipient.address);
    const visible = await takeMailCaps(q, {
      at,
      counters: [
        {
          hash: addressHasher.hash(`org:${organizationId}:${address}`),
          max: ALERT_EMAIL_LIMITS.confirmationMailsPerAddressPerDay,
        },
        {
          hash: addressHasher.hash(`org-mails:${organizationId}`),
          max: ALERT_EMAIL_LIMITS.confirmationMailsPerOrganizationPerDay,
        },
      ],
    });
    if (visible !== 0) return { kind: "refused" };
    const silent = await takeMailCaps(q, {
      at,
      counters: [
        { hash: addressHasher.hash("service-mails"), max: confirmationsPerDay },
        { hash: addressHasher.hash(address), max: ALERT_EMAIL_LIMITS.confirmationMailsPerAddressPerDay },
      ],
    });
    if (silent !== 0) return { kind: "silent" };
    const token = randomBytes(32).toString("base64url");
    await setRecipientToken(q, {
      recipientId: recipient.id,
      tokenHash: sha256(token),
      expiresAt: new Date(at.getTime() + ALERT_EMAIL_LIMITS.confirmationTtlS * 1_000),
    });
    return { kind: "sent", mail: { recipientId: recipient.id, address: recipient.address, token } };
  }

  /**
   * Slice 26f2: whether the caller may act on this channel. Everyone with an Organization-wide role may; a Member only on
   * a channel tagged to an App they administer (an untagged channel does not exist for them; a viewer grant is refused).
   */
  async function channelAccess(
    q: Queryable,
    principal: PrincipalOf<"admin">,
    channelId: string,
  ): Promise<"ok" | "hidden" | "forbidden"> {
    if (principal.role !== "member") return "ok";
    const channel = await findChannel(q, channelId);
    if (channel === null || channel.app_id === null) return "hidden";
    return appAccess(q, principal, channel.app_id, "write");
  }

  routes.get("/v1/alert-channels", admin, async (c) => {
    const { organizationId } = c.var.principal;
    // A Member sees the channels of their Apps only, never the Organization's own.
    const channels = await db.tx({ organizationId }, async (q) => {
      const scope = await appScope(q, c.var.principal);
      return listChannels(q, scope ?? undefined);
    });
    return c.json({ channels, smtp_configured: smtpConfigured } satisfies ListAlertChannelsResponse);
  });

  // The URL and a webhook's signing secret go in here; only the secret comes back, in this response only. An email
  // channel's recipients each get a confirmation mail (after the commit), within the daily limit per address.
  // Slice 24b4: making or removing a channel changes who hears of an attack: a member needs a step-up.
  routes.post(
    "/v1/alert-channels",
    admin,
    requireStepUp(db),
    limitBody(),
    validateJson(CreateAlertChannelRequestSchema),
    async (c) => {
      const { organizationId } = c.var.principal;
      const request = c.req.valid("json");
      const actor = auditActor(c);
      const appId = request.app_id;

      // Slice 26f2: a channel can be tagged to an App of the Organization; a Member makes only tagged channels, for an
      // App they administer. Asked first, so that nobody else's request costs a lookup, and asked again in the
      // transaction that writes (slice 26j): the access can end while the name is being resolved.
      if (c.var.principal.role === "member" && appId === undefined) return problem(c, "forbidden");
      const appRefusal = async (q: Queryable): Promise<"not-found" | "forbidden" | null> => {
        if (appId === undefined) return null;
        const access =
          (await findApp(q, appId)) === null ? "hidden" : await appAccess(q, c.var.principal, appId, "write");
        return access === "ok" ? null : access === "hidden" ? "not-found" : "forbidden";
      };
      const refusal = await db.tx({ organizationId }, appRefusal);
      if (refusal !== null) return problem(c, refusal);

      if (request.kind === "email") {
        if (!smtpConfigured) return problem(c, "conflict", undefined, "smtp-not-configured");
        const created = await db.tx<
          | { channel: AlertChannel; mails: ConfirmationMail[] }
          | "conflict"
          | "too-many-email-channels"
          | "not-found"
          | "forbidden"
        >({ organizationId }, async (q) => {
          await lockOrganization(q, organizationId);
          const refused = await appRefusal(q);
          if (refused !== null) return refused;
          if ((await countChannels(q)) >= INCIDENT_LIMITS.channelsMax) return "conflict";
          // At most 20 email channels a day, deletions notwithstanding: each brings confirmation mails.
          const createdToday = await takeMailCaps(q, {
            at: now(),
            counters: [
              {
                hash: addressHasher.hash(`org-email-channels:${organizationId}`),
                max: ALERT_EMAIL_LIMITS.emailChannelsPerOrganizationPerDay,
              },
            ],
          });
          if (createdToday !== 0) return "too-many-email-channels";
          const id = newId("chn");
          await insertChannel(q, {
            id,
            organizationId,
            kind: "email",
            name: request.name,
            url: null,
            signingSecret: null,
            createdAt: now(),
            appId: appId ?? null,
          });
          const recipients = await insertRecipients(q, {
            organizationId,
            channelId: id,
            addresses: request.recipients,
          });
          const mails: ConfirmationMail[] = [];
          for (const recipient of recipients) {
            // A recipient over any cap stays pending without a link; a resend later may send one.
            const issued = await issueToken(q, organizationId, recipient);
            if (issued.kind === "sent") mails.push(issued.mail);
          }
          // The addresses stay out of the entry: it counts them.
          await audit(q, actor, {
            action: "alert_channel.create",
            appId,
            target: { kind: "alert_channel", id },
            summary: `Created the email alert channel ${quoted(request.name)} with ${recipients.length} recipients.`,
            at: now(),
          });
          const channel = await findChannel(q, id);
          return channel === null ? "conflict" : { channel, mails };
        });
        if (created === "conflict" || created === "not-found" || created === "forbidden") return problem(c, created);
        if (created === "too-many-email-channels") {
          c.header("Retry-After", String(untilNextUtcDay(now())));
          return problem(c, "too-many-email-channels");
        }
        notifier.confirmations(organizationId, created.mails);
        return c.json({ channel: created.channel } satisfies CreateAlertChannelResponse, 201);
      }

      const { kind, name, url } = request;
      // Fast feedback: the same check runs again before every delivery (DNS can change). The message is fixed
      // text: it never echoes the URL, which may itself be a secret.
      // The lookup is bounded: a host that does not answer in time is "could not be resolved".
      const lookupBound = AbortSignal.timeout(deps.alertLookupTimeoutMs ?? LOOKUP_TIMEOUT_MS);
      const destination = await checkDestination(url, {
        resolve: resolveWithin(resolve, lookupBound),
        allowPrivate: deps.allowPrivateAlertUrls,
      });
      if (!destination.ok) return problem(c, "validation", [{ path: "url", message: destination.reason }]);
      const ended = await c.get("stillAllowed")?.();
      if (ended) return problem(c, ended);

      const signingSecret = kind === "webhook" ? generateSigningSecret() : null;
      const channel = await db.tx<AlertChannel | "conflict" | "not-found" | "forbidden">(
        { organizationId },
        async (q) => {
          // Serialises creations per Organization, so that the limit holds under concurrent requests.
          await lockOrganization(q, organizationId);
          const refused = await appRefusal(q);
          if (refused !== null) return refused;
          if ((await countChannels(q)) >= INCIDENT_LIMITS.channelsMax) return "conflict";
          const at = now();
          const created = await insertChannel(q, {
            id: newId("chn"),
            organizationId,
            kind,
            name,
            url,
            signingSecret,
            createdAt: at,
            appId: appId ?? null,
          });
          // The URL and the signing secret stay out of the entry: a URL can itself be a secret.
          await audit(q, actor, {
            action: "alert_channel.create",
            appId,
            target: { kind: "alert_channel", id: created.id },
            summary: `Created the ${kind} alert channel ${quoted(name)}.`,
            at,
          });
          return created;
        },
      );
      if (typeof channel === "string") return problem(c, channel);
      const body: CreateAlertChannelResponse =
        signingSecret === null ? { channel } : { channel, signing_secret: signingSecret };
      return c.json(body, 201);
    },
  );

  routes.delete("/v1/alert-channels/:channelId", admin, requireStepUp(db), async (c) => {
    const { organizationId } = c.var.principal;
    const channelId = c.req.param("channelId");
    const actor = auditActor(c);
    const deleted = ID_PATTERNS.chn.test(channelId)
      ? await db.tx<boolean | "forbidden">({ organizationId }, async (q) => {
          const channel = await findChannel(q, channelId);
          if (channel === null) return false;
          const access = await channelAccess(q, c.var.principal, channelId);
          if (access !== "ok") return access === "hidden" ? false : "forbidden";
          if (!(await deleteChannel(q, channelId))) return false;
          await audit(q, actor, {
            action: "alert_channel.delete",
            appId: channel.app_id ?? undefined,
            target: { kind: "alert_channel", id: channelId },
            summary: `Deleted the ${channel.kind} alert channel ${quoted(channel.name)}.`,
            at: now(),
          });
          return true;
        })
      : false;
    if (deleted === "forbidden") return problem(c, "forbidden");
    if (!deleted) return problem(c, "not-found");
    return c.body(null, 204);
  });

  // Sends one test alert, synchronously, one attempt. Needs no body. An email channel's goes to its confirmed
  // recipients only, so it needs SMTP settings and at least one of them. The audit entry is written before the send,
  // in the transaction that checks the channel: the alert leaves the service whatever its outcome.
  routes.post("/v1/alert-channels/:channelId/test", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const channelId = c.req.param("channelId");
    const actor = auditActor(c);
    const checked = ID_PATTERNS.chn.test(channelId)
      ? await db.tx({ organizationId }, async (q) => {
          const channel = await findChannel(q, channelId);
          if (channel === null) return "not-found" as const;
          const access = await channelAccess(q, c.var.principal, channelId);
          if (access !== "ok") return access === "hidden" ? ("not-found" as const) : ("forbidden" as const);
          if (channel.kind === "email") {
            if (!smtpConfigured) return "smtp-not-configured" as const;
            if (!channel.recipients.some((recipient) => recipient.status === "confirmed")) {
              return "no-confirmed-recipients" as const;
            }
          }
          await audit(q, actor, {
            action: "alert_channel.test",
            appId: channel.app_id ?? undefined,
            target: { kind: "alert_channel", id: channelId },
            summary: `Sent a test alert to the ${channel.kind} alert channel ${quoted(channel.name)}.`,
            at: now(),
          });
          return "ok" as const;
        })
      : ("not-found" as const);
    if (checked === "not-found") return problem(c, "not-found");
    if (checked === "forbidden") return problem(c, "forbidden");
    if (checked !== "ok") return problem(c, "conflict", undefined, checked);
    const delivery = await notifier.test(channelId, organizationId);
    // Deleted in the meantime.
    if (delivery === null) return problem(c, "not-found");
    return c.json({ delivery } satisfies TestAlertChannelResponse);
  });

  // A new confirmation mail for a pending recipient: a new token replaces the old one, and it counts toward the
  // address's mails of the day. By recipient id, so that no address travels in a URL.
  routes.post("/v1/alert-channels/:channelId/recipients/:recipientId/resend", admin, async (c) => {
    const { organizationId } = c.var.principal;
    const channelId = c.req.param("channelId");
    const recipientId = c.req.param("recipientId");
    if (!ID_PATTERNS.chn.test(channelId) || !ID_PATTERNS.rcp.test(recipientId)) return problem(c, "not-found");
    const actor = auditActor(c);
    const result = await db.tx({ organizationId }, async (q) => {
      const access = await channelAccess(q, c.var.principal, channelId);
      if (access === "hidden") return { kind: "not-found" as const };
      if (access === "forbidden") return { kind: "forbidden" as const };
      const recipient = await findRecipient(q, channelId, recipientId);
      if (recipient === null) return { kind: "not-found" as const };
      if (recipient.status === "confirmed") return { kind: "confirmed" as const };
      if (!smtpConfigured) return { kind: "no-smtp" as const };
      const issued = await issueToken(q, organizationId, recipient);
      if (issued.kind === "refused") return { kind: "limited" as const };
      // Recorded whether the mail went out or was silently held (review F6): the entry says the same either way.
      await audit(q, actor, {
        action: "alert_recipient.resend",
        appId: (await findChannel(q, channelId))?.app_id ?? undefined,
        target: { kind: "alert_recipient", id: recipientId },
        summary: `Asked for a new confirmation mail to the recipient ${recipientId} of the channel ${channelId}.`,
        at: now(),
      });
      // Silent: answered as sent, nothing goes out, the recipient stays pending with its earlier link (review F6).
      return { kind: "sent" as const, recipient, mail: issued.kind === "sent" ? issued.mail : null };
    });
    switch (result.kind) {
      case "not-found":
        return problem(c, "not-found");
      case "forbidden":
        return problem(c, "forbidden");
      case "confirmed":
        return problem(c, "conflict", undefined, "recipient-confirmed");
      case "no-smtp":
        return problem(c, "conflict", undefined, "smtp-not-configured");
      case "limited":
        c.header("Retry-After", String(untilNextUtcDay(now())));
        return problem(c, "too-many-confirmations");
      case "sent":
        if (result.mail !== null) notifier.confirmations(organizationId, [result.mail]);
        return c.json({ recipient: result.recipient } satisfies ResendConfirmationResponse, 202);
    }
  });

  // Public: no key. The link of a confirmation mail leads to the Console, which posts the token here. At most 600
  // requests a minute in all, and 5 attempts per token. Unknown, used, expired and spent tokens get the same 200
  // answer: nothing tells them apart, and nothing about an address, a channel or an Organization comes back. The
  // token is never logged.
  routes.post(
    "/v1/alert-recipients/confirm",
    // The body is checked first (review F3): a malformed request costs nothing of the global minute.
    limitBody(),
    validateJson(ConfirmAlertRecipientRequestSchema),
    async (c) => {
      const { allowed, retryAfterS } = confirmGlobal.take("all", now().getTime());
      if (!allowed) {
        c.header("Retry-After", String(retryAfterS));
        return problem(c, "too-many-confirm-requests");
      }
      const tokenHash = sha256(c.req.valid("json").token);
      // Counted before the lookup, whether or not any recipient holds the token.
      const confirmed = takeAttempt(tokenHash) && (await db.tx("none", (q) => confirmRecipient(q, tokenHash, now())));
      return c.json({ confirmed } satisfies ConfirmAlertRecipientResponse, 200);
    },
  );

  return routes;
}
