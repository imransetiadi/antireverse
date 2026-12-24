// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
import { z } from "zod";
import { AUDIT_REASON_ERROR_CODES } from "./audit.ts";
import { deepFreeze } from "./shared.ts";

const ProblemErrorSchema = z.object({
  /** Where the value is, joined with dots: `events.1.request.status`. Empty for the document itself. */
  path: z.string(),
  message: z.string(),
});
export type ProblemError = z.infer<typeof ProblemErrorSchema>;

/**
 * Why a 409 `conflict` was refused, when the API can say so: a client acts on this member, never on the
 * `detail` text. A 409 without a reason (a Policy published meanwhile, a Build id taken) is still valid.
 */
export const CONFLICT_REASONS = deepFreeze([
  "incident-resolved",
  "actor-unknown",
  "prefix-allowlisted",
  "containment-limit",
  "containment-ended",
  "allowlist-duplicate",
  "allowlist-limit",
  "beacon-token-taken",
  "containment-not-applicable",
  // Slice 14 (Verified Targets): the target is in the current Rules of Engagement's scope (sign a version without it
  // first), the Organization has the most targets allowed, or the host is already a target of the Organization.
  "target-in-scope",
  "target-limit",
  "target-duplicate",
  // Slice 26j: the same, for a Member who does not see the target that holds the host.
  "target-unavailable",
  // Slice 06b (email alerts): the service has no SMTP settings, so email cannot be sent; a resend for a recipient
  // that has already confirmed; a test alert to an email channel none of whose recipients has confirmed yet.
  "smtp-not-configured",
  "recipient-confirmed",
  "no-confirmed-recipients",
  // Slice 12a (Reverse Assessment): an Assessment request without files for a Build that has no kept artifact.
  "artifact-required",
  // Slice 15a (Pentest Campaigns). Creation: the Organization already has a queued or running Campaign; the target's
  // ownership check is not current; there are no signed Rules of Engagement, the target is not in their scope, they
  // were signed more than 90 days ago, or they allow less than the intensity asked for. Stop: the Campaign has ended
  // or is already being stopped.
  "campaign-active",
  "campaign-target-not-verified",
  "campaign-no-rules",
  "campaign-target-out-of-scope",
  "campaign-rules-too-old",
  "campaign-intensity-exceeds",
  // The Rules of Engagement exclude the ownership file's path, which a Campaign for a target verified through the
  // file fetches at its start (slice 50: a target verified through DNS is not refused for it).
  "campaign-verification-path-excluded",
  // Slice 55: the launch gives test accounts, and the signed Rules of Engagement do not allow them.
  "campaign-accounts-not-allowed",
  "campaign-ended",
  // Slice 18i (D-210): an admin key's lift of App safe mode the operator holds; only the operator lifts it.
  "safe-mode-held-by-operator",
  // Slice 18i, step D: an admin key's change of an App's Guard level the operator set; only the operator changes it.
  "guard-switch-held-by-operator",
  // Slice 24a: a claim of an Organization that already has a member; its Owner adds people (slice 24c).
  "organization-claimed",
  "invitation-limit",
  "already-member",
  "last-owner",
  "key-limit",
  "passkey-limit",
  "passkey-exists",
  "member-is-self",
  "member-in-other-organization",
  // Slice 26a: a grant is for a member with no Organization-wide access.
  "member-has-organization-access",
] as const);
export type ConflictReason = (typeof CONFLICT_REASONS)[number];

/** An `application/problem+json` document. */
export const ProblemSchema = z.object({
  type: z.string(),
  title: z.string(),
  status: z.int().min(100).max(599),
  detail: z.string().optional(),
  errors: z.array(ProblemErrorSchema).optional(),
  /** Only on some 409 `conflict` documents. */
  reason: z.enum(CONFLICT_REASONS).optional(),
  /** Only on a 400 `validation` document that refuses the reason header (slice 18a): why, as `AUDIT_REASON_ERROR_CODES`. */
  code: z.enum(AUDIT_REASON_ERROR_CODES).optional(),
});
export type Problem = z.infer<typeof ProblemSchema>;

/** The part of a zod error this module reads. Every `ZodError` fits. */
export interface ZodErrorLike {
  readonly issues: ReadonlyArray<{ readonly path: ReadonlyArray<PropertyKey>; readonly message: string }>;
}

/**
 * Maps a zod error to the `errors` member of a problem document: one entry per issue, in order.
 * zod messages name the expectation, never the rejected value, so a key cannot leak through them.
 */
export function toProblemErrors(error: ZodErrorLike): ProblemError[] {
  return error.issues.map((issue) => ({ path: issue.path.map(String).join("."), message: issue.message }));
}
