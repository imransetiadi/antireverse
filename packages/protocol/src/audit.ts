// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { ID_PATTERNS } from "./constants.ts";
import { deepFreeze, isoDateTime, nameText, text } from "./shared.ts";

// The audit log (slice 18a, FR-CON-06, SECURITY O6 / SC-LOG-01): one entry per administrative change, written by the
// API in the change's own transaction, hash-chained per Organization. `hash = sha256(prev_hash ‖ canonicalJson(entry
// without hash))` (`auditHash` of the server entry); the first entry's `prev_hash` is `AUDIT_GENESIS_HASH`; `seq` runs
// from 1 per Organization without gaps. A summary never holds a key, a token, a secret, an email address or a Canary
// value: it names identifiers and counts.

/**
 * Every action an entry can name, `<resource>.<verb>`: a closed list. Each mutating administrative route maps to one
 * (the API's route-table test enforces it).
 */
export const AUDIT_ACTIONS = deepFreeze([
  "organization.create",
  "app.create",
  "build.register",
  "assessment.create",
  "finding.ignore",
  "finding.reopen",
  "policy.publish",
  "policy.rule.promote",
  "policy.rollback",
  "patch.promote",
  "patch.demote",
  "incident.acknowledge",
  "incident.resolve",
  "containment.create",
  "containment.lift",
  "allowlist_entry.create",
  "allowlist_entry.delete",
  "alert_channel.create",
  "alert_channel.delete",
  "alert_channel.test",
  "alert_recipient.resend",
  "target.create",
  "target.delete",
  "target.verify",
  "rules_of_engagement.sign",
  // Slice 18b: data controls. The deletion request, its cancellation and a subject erasure need a reason.
  "organization.export",
  "organization.deletion.request",
  "organization.deletion.cancel",
  "subject.export",
  "subject.erase",
  // Slice 18c: the Event retention. Shortening it needs a reason.
  "organization.retention.update",
  // Slice 15a: Pentest Campaigns. Creating and stopping one need a reason (admin key). Start, end and refusal are the
  // system's entries; the kill switch and a suspension are the operator's, one entry per affected Organization.
  "campaign.create",
  "campaign.stop",
  "campaign.start",
  "campaign.end",
  "campaign.refuse",
  "campaign.operator_kill",
  "campaign.operator_suspend",
  "campaign.operator_resume",
  // Slice 18i, step B: App safe mode, thrown and lifted by an admin key or the operator, a reason both ways (D-209).
  "app.safe_mode.enable",
  "app.safe_mode.disable",
  // Slice 18i, step C: global safe mode, the operator's only; one entry each way in every affected Organization's
  // chain, written by the fan-out after the switch commits (D-205).
  "platform.safe_mode.enable",
  "platform.safe_mode.disable",
  // Slice 18i, step D: the Guard kill switch. One App's level, set by an admin key or the operator, a reason both ways;
  // the global level, the operator's, fanned out to every affected Organization's chain like global safe mode.
  "guard.switch.update",
  "platform.guard.update",
  // Slice 24a: a user claims an Organization made before user accounts, with its admin key, and becomes its Owner.
  "organization.claim",
  // Slice 24a: a member signed in; one entry in each Organization they are a member of (SC-LOG-02).
  "user.sign_in",
  // Slice 24c1: members and invitations. By a user; summaries name ids and roles, never addresses.
  "member.invite",
  "member.invitation_revoke",
  "member.join",
  "member.decline",
  "member.role_change",
  "member.remove",
  // Slice 26a: an Owner gave a Member a role on one App, or took it away; summaries name ids and the role.
  "member.app_access.set",
  "member.app_access.remove",
  // Slice 24c2: an admin key made or revoked by an Owner; summaries name the key's id, name and expiry, never the key.
  "key.create",
  "key.revoke",
  // Slice 24b: a member's passkeys and step-up; summaries name ids and the method, never credential material.
  "passkey.add",
  "passkey.remove",
  // Slice 24k: an Owner reset a member's passkeys (a lost device); the summary names the member and the counts.
  "passkey.reset",
  "session.step_up",
  // Slice 24d: a member ends one of their sessions or all the others, or rotates the token of the one in use.
  "session.revoke",
  "session.revoke_others",
  "session.rotate",
] as const);
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

/** What an entry's target is. */
export const AUDIT_TARGET_KINDS = deepFreeze([
  "organization",
  "app",
  "build",
  "assessment",
  "finding",
  "policy",
  "patch",
  "incident",
  "containment",
  "allowlist_entry",
  "alert_channel",
  "alert_recipient",
  "target",
  "rules_of_engagement",
  // Slice 18b: a deletion request (its `del_` id) and an end user named by actor hash (`iph_`).
  "organization_deletion",
  "subject",
  // Slice 15a.
  "campaign",
  // Slice 24c1: a member (its `usr_` id) and an invitation (its `inv_` id).
  "member",
  "invitation",
  // Slice 24c2: an admin key (its `key_` id).
  "api_key",
  // Slice 24b: a passkey (its `pk_` id) and a session (its `ses_` id).
  "passkey",
  "session",
] as const);
export type AuditTargetKind = (typeof AUDIT_TARGET_KINDS)[number];

export const AUDIT_LIMITS = {
  /** Characters of a reason, after trimming. */
  reasonMax: 500,
  /** Characters of a summary. */
  summaryMax: 500,
  /** Characters of a target id (a policy's is `<app id>/<environment>`). */
  targetIdMax: 128,
  /** Entries of a list page without `limit`. */
  listDefault: 50,
  /** Largest `limit` of a list page. */
  listMax: 200,
} as const;

/**
 * The request header that carries the reason of a change. Optional on every mutating route, required on some.
 *
 * Its value is the reason as percent-encoded UTF-8 (`encodeAuditReason`), so that any script fits in a header. The API
 * decodes it strictly: a `%` not followed by two hex digits, or bytes that are not valid UTF-8, is a 400. The 1–500
 * character limit and the refusal of control characters apply to the decoded text, which is what the entry stores.
 * Plain ASCII without `%` is its own encoding and needs no change; a literal `%` must be sent as `%25` (an unescaped
 * one is refused, never guessed at). `+` is a plus, not a space. A raw header character outside printable ASCII
 * (0x20–0x7E) is a 400 before decoding. The decoded text must pass `AuditReasonSchema`, and a reason holding anything
 * shaped like a key, a token, a secret or an email address is a 400: it is stored as given, never rewritten.
 */
export const AUDIT_REASON_HEADER = "X-Airverse-Reason";

/**
 * Why a reason header was refused: the `code` member of the 400 `validation` problem (the error's `path` is
 * `headers.x-airverse-reason`). A client acts on the code, never on the message text.
 * - `reason-not-ascii`: a raw header character outside printable ASCII (0x20–0x7E); percent-encode it.
 * - `reason-bad-encoding`: a `%` that does not start a two-hex-digit escape, or bytes that are not UTF-8.
 * - `reason-empty`: nothing left after decoding and trimming.
 * - `reason-too-long`: more than 500 characters after decoding and trimming.
 * - `reason-unsafe-characters`: a character `AuditReasonSchema` refuses (controls, separators, bidi, zero-width).
 * - `reason-holds-secret`: anything shaped like a key, a token, a secret or an email address (`holdsSecretShape`).
 */
export const AUDIT_REASON_ERROR_CODES = deepFreeze([
  "reason-not-ascii",
  "reason-bad-encoding",
  "reason-empty",
  "reason-too-long",
  "reason-unsafe-characters",
  "reason-holds-secret",
] as const);
export type AuditReasonErrorCode = (typeof AUDIT_REASON_ERROR_CODES)[number];

/**
 * Shapes of what must never reach an audit entry: admin and Shield keys and webhook signing secrets (`aro_`, `ark_`,
 * `whsec_` and 8 or more characters), Canary keys (`ak_live_` and 8 or more) and routes, beacon tokens (`bcn_` and 24
 * hex), any run of 43 or more base64url characters (the secret part of a key, a verification or a confirmation
 * token), and email addresses. A prefix counts wherever no letter or digit precedes it, so `k_aro_…` counts too.
 */
// Not deep-frozen: a frozen global RegExp cannot reset its lastIndex, which `replace` does.
const SECRET_SHAPES: ReadonlyArray<readonly [RegExp, string]> = Object.freeze([
  [/(?<![A-Za-z0-9])(?:aro|ark|whsec)_[A-Za-z0-9_-]{8,}/g, "[key]"],
  [/(?<![A-Za-z0-9])ak_live_[0-9A-Za-z]{8,}/g, "[key]"],
  [/(?<![A-Za-z0-9])bcn_[0-9a-f]{24}/g, "[token]"],
  [/\/api\/internal\/[0-9a-z]{8}\/(?:export|debug|config|backup|sync)/g, "[canary]"],
  [/[A-Za-z0-9_-]{43,}/g, "[token]"],
  [/[^\s"'<>()[\]]+@[^\s"'<>()[\]]+/g, "[email]"],
] as const);

/**
 * True when `text` holds anything shaped like a key, a token, a secret or an email address (see `SECRET_SHAPES`):
 * the API refuses such a reason (`reason-holds-secret`); a client can check before sending.
 */
export function holdsSecretShape(text: string): boolean {
  return SECRET_SHAPES.some(([pattern]) => new RegExp(pattern.source).test(text));
}

/** `text` with every secret shape replaced by `[key]`, `[token]`, `[canary]` or `[email]`: how summaries are kept. */
export function scrubSecretShapes(text: string): string {
  let scrubbed = text;
  for (const [pattern, replacement] of SECRET_SHAPES) scrubbed = scrubbed.replace(pattern, replacement);
  return scrubbed;
}

/**
 * A reason as the value of `AUDIT_REASON_HEADER`: percent-encoded UTF-8 (`encodeURIComponent`), only printable ASCII.
 * Throws a TypeError for text with a lone surrogate, which has no UTF-8 form.
 */
export function encodeAuditReason(text: string): string {
  try {
    return encodeURIComponent(text);
  } catch {
    throw new TypeError("A reason must not contain a lone surrogate.");
  }
}

/** The `prev_hash` of an Organization's first entry. */
export const AUDIT_GENESIS_HASH = "0".repeat(64);

/** Media type of `GET /v1/audit/export`: one entry per line, oldest first. */
export const AUDIT_EXPORT_CONTENT_TYPE = "application/x-ndjson";

const HashSchema = z.string().regex(/^[0-9a-f]{64}$/);

/**
 * A reason after decoding the header (`AUDIT_REASON_HEADER`): trimmed, then 1..500 characters, none of the characters
 * refused in a name (C0 and C1 controls, line and paragraph separators, bidi embeddings, overrides and isolates,
 * zero-width space, BOM, lone surrogates). The API also refuses a reason holding anything shaped like a key, a token,
 * a secret or an email address.
 */
export const AuditReasonSchema = nameText(AUDIT_LIMITS.reasonMax);

/** Who can act in an entry. */
export const AUDIT_ACTOR_KINDS = ["admin_key", "user", "system", "operator"] as const;
export type AuditActorKind = (typeof AUDIT_ACTOR_KINDS)[number];

const AuditActorSchema = z
  .object({
    kind: z.enum(AUDIT_ACTOR_KINDS),
    key_id: z.string().regex(ID_PATTERNS.key).optional(),
    user_id: z.string().regex(ID_PATTERNS.usr).optional(),
  })
  .strict()
  .refine((actor) => (actor.kind === "admin_key") === (actor.key_id !== undefined), {
    message: "An admin key's entry names the key; no other actor names one.",
    path: ["key_id"],
  })
  .refine((actor) => (actor.kind === "user") === (actor.user_id !== undefined), {
    message: "A user's entry names the user; no other actor names one.",
    path: ["user_id"],
  });

/** One audit entry. Optional members are absent, never null: the hash covers exactly the members present. */
export const AuditEntrySchema = z.object({
  id: z.string().regex(ID_PATTERNS.aud),
  organization_id: z.string().regex(ID_PATTERNS.org),
  seq: z.int().min(1).max(Number.MAX_SAFE_INTEGER),
  at: isoDateTime(),
  /**
   * Who acted. `admin_key`: an admin key, named by `key_id`. `user`: a signed-in member of the Organization, named by
   * `user_id` (slice 24a). `system`: the API itself (a Campaign it started, ended or refused; slice 15a). `operator`:
   * the service's operator, through the operator routes. Only an admin key has a `key_id`, only a user a `user_id`.
   */
  actor: AuditActorSchema,
  action: z.enum(AUDIT_ACTIONS),
  app_id: z.string().regex(ID_PATTERNS.app).optional(),
  target: z.object({ kind: z.enum(AUDIT_TARGET_KINDS), id: text(AUDIT_LIMITS.targetIdMax).min(1) }),
  reason: text(AUDIT_LIMITS.reasonMax).min(1).optional(),
  summary: text(AUDIT_LIMITS.summaryMax).min(1),
  /** The id of the request that made the change (its `X-Request-Id` response header). */
  request_id: z.uuid(),
  prev_hash: HashSchema,
  hash: HashSchema,
});
export type AuditEntry = z.infer<typeof AuditEntrySchema>;

/**
 * One entry line of the NDJSON export (every line after the first, `AuditExportHeadLineSchema`): an entry with its
 * hashes, so that anyone can recompute the chain. Strict: a line with other members (the head line) is not an entry.
 */
export const AuditExportLineSchema = AuditEntrySchema.strict();

const listLimit = z
  .string()
  .regex(/^[0-9]{1,9}$/, `Expected an integer from 1 to ${AUDIT_LIMITS.listMax}.`)
  .transform(Number)
  .pipe(z.int().min(1).max(AUDIT_LIMITS.listMax));

/**
 * Query of `GET /v1/audit`, newest first. Every filter optional: `from` inclusive, `to` exclusive; `cursor` is the
 * `next_cursor` of the previous page (entries with a lower `seq`).
 */
export const AuditQuerySchema = z.object({
  action: z.enum(AUDIT_ACTIONS).optional(),
  app_id: z.string().regex(ID_PATTERNS.app, "Expected an App id.").optional(),
  target_id: text(AUDIT_LIMITS.targetIdMax).min(1).optional(),
  from: isoDateTime().optional(),
  to: isoDateTime().optional(),
  cursor: z
    .string()
    .regex(/^[1-9][0-9]{0,15}$/, "Expected the next_cursor of a previous page.")
    .transform(Number)
    .optional(),
  limit: listLimit.default(AUDIT_LIMITS.listDefault),
});
export type AuditQuery = z.infer<typeof AuditQuerySchema>;

export const ListAuditResponseSchema = z.object({
  entries: z.array(AuditEntrySchema),
  /** Pass as `cursor` for the next page; null on the last page. */
  next_cursor: z.string().nullable(),
});
export type ListAuditResponse = z.infer<typeof ListAuditResponseSchema>;

/**
 * The meaning of `first_broken_seq` in `GET /v1/audit/verify`: the first seq at which the chain no longer holds; the
 * entry before it may be the altered one. (Re-hashing an altered entry makes it hold again by itself, so the break
 * shows at the next entry, whose `prev_hash` no longer matches.)
 */
export const AUDIT_VERIFY_DOC =
  "valid is true when every entry from seq 1 to the head holds. first_broken_seq is the first seq at which the chain no longer holds; the entry before it may be the altered one. null when valid.";

/**
 * The chain head of an Organization as the API states it: its last `seq` (0 before any entry), that entry's `hash`
 * (`AUDIT_GENESIS_HASH` before any), and when it was read.
 */
export const AuditHeadSchema = z.object({
  organization_id: z.string().regex(ID_PATTERNS.org),
  seq: z.int().min(0).max(Number.MAX_SAFE_INTEGER),
  hash: HashSchema,
  at: isoDateTime(),
});
export type AuditHead = z.infer<typeof AuditHeadSchema>;

/**
 * The head signed with the API's audit key (Ed25519; never the Policy key): `signature` is over the UTF-8 bytes of
 * `canonicalJson(head)`, 64 bytes as 86 base64url characters; `key_id` names the key (`GET /v1/audit/public-key`).
 * A verifier that keeps a signed head can later tell a truncated or rewritten chain: the chain must still hold the
 * entry with that `seq` and `hash`.
 */
export const SignedAuditHeadSchema = z.object({
  head: AuditHeadSchema,
  key_id: z.string().regex(/^[0-9a-f]{16}$/),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
});
export type SignedAuditHead = z.infer<typeof SignedAuditHeadSchema>;

/** The first line of the NDJSON export: the signed head the export runs up to. Entry lines carry no `type`. */
export const AuditExportHeadLineSchema = SignedAuditHeadSchema.extend({ type: z.literal("audit_head") });
export type AuditExportHeadLine = z.infer<typeof AuditExportHeadLineSchema>;

/** `GET /v1/audit/public-key`: the public half of the audit key. Public, like the Policy signing key. */
export const AuditPublicKeyResponseSchema = z.object({
  key_id: z.string().regex(/^[0-9a-f]{16}$/),
  algorithm: z.literal("Ed25519"),
  /** The raw public key: 32 bytes as 43 base64url characters. */
  public_key: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});
export type AuditPublicKeyResponse = z.infer<typeof AuditPublicKeyResponseSchema>;

/**
 * `GET /v1/audit/verify`: the chain recomputed from the first entry up to the head, and the head signed.
 * `first_broken_seq`: see `AUDIT_VERIFY_DOC`. `last_seq` is the head's.
 */
export const AuditVerifyResponseSchema = z.object({
  verify: z
    .object({
      valid: z.boolean(),
      entries: z.int().min(0),
      last_seq: z.int().min(0),
      first_broken_seq: z.int().min(1).nullable(),
    })
    .refine((result) => result.valid === (result.first_broken_seq === null), "valid iff nothing is broken")
    .describe(AUDIT_VERIFY_DOC),
  signed_head: SignedAuditHeadSchema,
});
export type AuditVerifyResponse = z.infer<typeof AuditVerifyResponseSchema>;

/** An Organization's first entry. Its `hash` is `auditHash` of the rest (a protocol test checks it). */
export const EXAMPLE_AUDIT_ENTRY: AuditEntry = deepFreeze({
  id: "aud_0123456789abcdef01234567",
  organization_id: "org_0123456789abcdef01234567",
  seq: 1,
  at: "2026-11-13T09:00:00.000Z",
  actor: { kind: "admin_key", key_id: "key_0123456789abcdef01234567" },
  action: "policy.rule.promote",
  app_id: "app_0123456789abcdef01234567",
  target: { kind: "policy", id: "app_0123456789abcdef01234567/production" },
  reason: "Credential stuffing on /login since 08:40; monitor showed no false positives.",
  summary: "Published version 3 (2 Rules, 1 enforced); promoted to enforce: rul_0123456789abcdef01234567.",
  request_id: "6f1c2a4e-8d3b-4c5a-9e7f-0a1b2c3d4e5f",
  prev_hash: AUDIT_GENESIS_HASH,
  hash: "47b2c9768cb0f368ddb91cb5e6ef805ed4c777fce86565c46e33dc173296e6ad",
});

/** A signed head (its signature is illustrative: the example key is not published). */
export const EXAMPLE_SIGNED_AUDIT_HEAD: SignedAuditHead = deepFreeze({
  head: {
    organization_id: EXAMPLE_AUDIT_ENTRY.organization_id,
    seq: EXAMPLE_AUDIT_ENTRY.seq,
    hash: EXAMPLE_AUDIT_ENTRY.hash,
    at: "2026-11-13T09:05:00.000Z",
  },
  key_id: "0123456789abcdef",
  signature: "A".repeat(86),
});

// --- The operator chain (slice 18i, step A; D-205) ---------------------------------------------------------------
//
// The operator's own audit log: one append-only, hash-chained list for the whole service (not one per Organization),
// owner-only in the database, read and verified behind the operator token (`GET /v1/ops/audit`, `GET
// /v1/ops/audit/verify`). Every operator switch writes one entry, both ways, in the switch's own transaction, with
// the operator's reason. The actor is always the operator, so an entry names none. Hashing is the Organizations'
// chain's: `hash = sha256(prev_hash ‖ canonicalJson(entry without hash))` (`opsAuditHash`), the first entry's
// `prev_hash` is `AUDIT_GENESIS_HASH`, `seq` runs from 1 without gaps.

/**
 * Every action an operator-chain entry can name: a closed list. The `prove.*` actions are written from step A on, the
 * App safe-mode ones from step B, the global safe-mode ones from step C; the Guard actions are reserved for the later
 * steps of slice 18i, which write them.
 */
export const OPS_AUDIT_ACTIONS = deepFreeze([
  "prove.kill",
  "prove.enable",
  "prove.organization.suspend",
  "prove.organization.resume",
  "prove.model.disable",
  "prove.model.enable",
  "prove.model.clear_anomaly",
  // Slice 18i, step B.
  "app.safe_mode.enable",
  "app.safe_mode.disable",
  // Slice 18i, step C.
  "platform.safe_mode.enable",
  "platform.safe_mode.disable",
  // Reserved (slice 18i, step D).
  "guard.switch.update",
  "platform.guard.update",
] as const);
export type OpsAuditAction = (typeof OPS_AUDIT_ACTIONS)[number];

/**
 * What an operator-chain entry's target is: `platform` (a service-wide switch: id `campaigns` for the Campaign kill
 * switch, `campaign_model` for the model switch), `organization` (its `org_` id) or `app` (`<app id>/<environment>`
 * or an App id).
 */
export const OPS_AUDIT_TARGET_KINDS = deepFreeze(["platform", "organization", "app"] as const);
export type OpsAuditTargetKind = (typeof OPS_AUDIT_TARGET_KINDS)[number];

/** One operator-chain entry. Optional members are absent, never null: the hash covers exactly the members present. */
export const OpsAuditEntrySchema = z.object({
  id: z.string().regex(ID_PATTERNS.opa),
  seq: z.int().min(1).max(Number.MAX_SAFE_INTEGER),
  at: isoDateTime(),
  action: z.enum(OPS_AUDIT_ACTIONS),
  /** The Organization the switch acted on, when it acted on one. */
  organization_id: z.string().regex(ID_PATTERNS.org).optional(),
  app_id: z.string().regex(ID_PATTERNS.app).optional(),
  target: z.object({ kind: z.enum(OPS_AUDIT_TARGET_KINDS), id: text(AUDIT_LIMITS.targetIdMax).min(1) }),
  /** The operator's reason: every operator switch takes one. */
  reason: text(AUDIT_LIMITS.reasonMax).min(1),
  summary: text(AUDIT_LIMITS.summaryMax).min(1),
  /** The id of the request that threw the switch (its `X-Request-Id` response header). */
  request_id: z.uuid(),
  prev_hash: HashSchema,
  hash: HashSchema,
});
export type OpsAuditEntry = z.infer<typeof OpsAuditEntrySchema>;

/** Query of `GET /v1/ops/audit`, newest first: `cursor` is the `next_cursor` of the previous page. */
export const OpsAuditQuerySchema = AuditQuerySchema.pick({ cursor: true, limit: true });
export type OpsAuditQuery = z.infer<typeof OpsAuditQuerySchema>;

export const ListOpsAuditResponseSchema = z.object({
  entries: z.array(OpsAuditEntrySchema),
  /** Pass as `cursor` for the next page; null on the last page. */
  next_cursor: z.string().nullable(),
});
export type ListOpsAuditResponse = z.infer<typeof ListOpsAuditResponseSchema>;

/**
 * `GET /v1/ops/audit/verify`: the operator chain recomputed from the first entry up to the head read first, as
 * `GET /v1/audit/verify` does (`AUDIT_VERIFY_DOC`), and that head. The head is not signed: the operator reads it
 * behind the operator token.
 */
export const OpsAuditVerifyResponseSchema = z.object({
  verify: AuditVerifyResponseSchema.shape.verify,
  head: z.object({ seq: z.int().min(0).max(Number.MAX_SAFE_INTEGER), hash: HashSchema, at: isoDateTime() }),
});
export type OpsAuditVerifyResponse = z.infer<typeof OpsAuditVerifyResponseSchema>;

/** The operator chain's first entry. Its `hash` is `opsAuditHash` of the rest (a protocol test checks it). */
export const EXAMPLE_OPS_AUDIT_ENTRY: OpsAuditEntry = deepFreeze({
  id: "opa_0123456789abcdef01234567",
  seq: 1,
  at: "2026-12-09T10:00:00.000Z",
  action: "prove.enable",
  target: { kind: "platform", id: "campaigns" },
  reason: "Incident 12 closed: the runaway Campaign is understood.",
  summary: "The operator lifted the Campaign kill switch: new Campaigns can start.",
  request_id: "6f1c2a4e-8d3b-4c5a-9e7f-0a1b2c3d4e5f",
  prev_hash: AUDIT_GENESIS_HASH,
  hash: "4ae7da569dbf2fbd9b2ce67e0aa26ac053f266b4dd36dd191fa88f0b0abb95d9",
});
