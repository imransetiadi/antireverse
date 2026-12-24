import {
  ALERT_EMAIL_LIMITS,
  ASSESSMENT_LIMITS,
  AUTH_LIMITS,
  type AuditReasonErrorCode,
  BUILD_LIMITS,
  CAMPAIGN_LIMITS,
  CAMPAIGNS_VARIABLE,
  CONTAINMENT_LIMITS,
  type ConflictReason,
  EXPOSURE_LIMITS,
  LIMITS,
  ORGANIZATION_HEADER,
  type Problem,
  type ProblemError,
  SIMULATION_LIMITS,
  TARGET_LIMITS,
} from "@antireverse/protocol";
import type { Context } from "hono";

/** Bytes of a request body of the public attestation endpoints, at most. */
export const ATTEST_BODY_BYTES_MAX = 4_096;

const TYPE_BASE = "https://antireverse.dev/problems/";

// Every error the API can answer. One fixed text per kind: a response never says more than its kind,
// so it cannot reveal whether a key or a resource exists.
const PROBLEMS = {
  validation: { status: 400, title: "Invalid request" },
  "malformed-json": { status: 400, title: "Malformed JSON", detail: "The request body is not valid JSON." },
  unauthorized: {
    status: 401,
    title: "Unauthorized",
    detail: "A valid key is required. Send it as: Authorization: Bearer <key>.",
  },
  forbidden: { status: 403, title: "Forbidden", detail: "This kind of key cannot be used for this request." },
  "not-found": { status: 404, title: "Not found", detail: "The resource does not exist." },
  // Slice 29a: a confirmed plan's limit. Only what costs the platform money is refused (never Event ingest).
  "plan-limit": {
    status: 402,
    title: "Plan limit reached",
    detail: "This plan includes no more of this. See GET /v1/billing, or move to a larger plan.",
  },
  // Slice 24a: sign-in. One answer for every failed verification (unknown address, no code, wrong, expired, used,
  // spent), so that it says nothing about whether an account exists.
  "sign-in-failed": {
    status: 401,
    type: "sign-in-failed",
    title: "Sign-in failed",
    detail: "The code is wrong or no longer valid. Ask for a new code and try again.",
  },
  // Slice 24c3: `POST /v1/organizations` is closed unless the operator opens it (`AR_PUBLIC_ORGANIZATIONS=1`).
  "signup-closed": {
    status: 403,
    title: "Sign-up is closed",
    detail:
      "Organizations are made by a signed-in person: sign in to the Console and create one there. The operator can open this route for scripts.",
  },
  // Slice 24b: a sensitive act by a signed-in member needs a step-up in the last ten minutes.
  "step-up-required": {
    status: 403,
    title: "Step-up required",
    detail:
      "Confirm that it is you: use a passkey or a fresh email code (POST /v1/me/step-up), then repeat this request.",
  },
  // Slice 24e: the operator requires passkeys of Owners and Admins, and this member has one.
  "passkey-required": {
    status: 403,
    title: "Passkey required",
    detail:
      "This Organization's operator requires a passkey for your role: confirm with your passkey, not an email code.",
  },
  "passkeys-unavailable": {
    status: 503,
    title: "Passkeys unavailable",
    detail: "This service has no passkey settings (AR_WEBAUTHN_RP_ID and AR_WEBAUTHN_ORIGIN). Use an email code.",
  },
  "passkey-refused": {
    status: 400,
    title: "Passkey refused",
    detail: "The passkey was not accepted. Ask for new options and try again.",
  },
  "sign-in-unavailable": {
    status: 503,
    title: "Sign-in unavailable",
    detail: "This service cannot send sign-in codes: it has no mail settings. Use an admin key, or ask the operator.",
  },
  "too-many-sign-in-codes": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${AUTH_LIMITS.codesPerAddressPerHour} sign-in codes per address per hour. Try again after the time in Retry-After.`,
  },
  "too-many-sign-in-codes-for-address-today": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: "This address has had as many sign-in codes as it gets in a day. Try again after the time in Retry-After.",
  },
  "too-many-sign-in-codes-from-client-today": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail:
      "This network has asked for as many sign-in codes as one network gets in a day. Try again after the time in Retry-After.",
  },
  "too-many-vitals": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: "The Console has reported as many page loads in a minute as this service takes. Try again later.",
  },
  "too-many-passkey-challenges": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: "This network asked for many passkey sign-in challenges in a short time. Try again in a few minutes.",
  },
  "too-many-sign-in-codes-today": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail:
      "This service has sent as many sign-in codes as it sends in a day. Try again after the time in Retry-After.",
  },
  "organization-required": {
    status: 400,
    title: "Organization required",
    detail: `A signed-in member names the Organization it acts in: send its id as ${ORGANIZATION_HEADER}: <org_id>.`,
  },
  "claim-refused": {
    status: 403,
    title: "Forbidden",
    detail: "This is not a valid admin key of an Organization.",
  },

  "method-not-allowed": { status: 405, title: "Method not allowed", detail: "This resource answers GET only." },
  // A write against a resource that moved on: a Policy published meanwhile, or a Build id already registered.
  // Names nothing specific, only that the resource changed.
  conflict: {
    status: 409,
    title: "Conflict",
    detail: "This resource was changed by someone else in the meantime. Reload it and try again.",
  },
  "payload-too-large": {
    status: 413,
    title: "Payload too large",
    detail: `The request body is larger than ${LIMITS.bodyBytesMax} bytes.`,
  },
  "too-many-streams": {
    status: 429,
    title: "Too many live streams",
    detail: `At most ${LIMITS.streamsPerOrganization} live streams can be open per Organization.`,
  },
  internal: { status: 500, title: "Internal server error" },
  // Slice 18a: a sensitive change (a Rule or virtual patch promoted to enforce, a containment, signing Rules of
  // Engagement, deleting a target) needs a reason in the X-Airverse-Reason header.
  "reason-required": {
    status: 400,
    title: "Reason required",
    detail: "This change needs a reason. Send it as: X-Airverse-Reason: <1 to 500 characters>.",
  },
  // The public attestation endpoints (slice 03). One text for an unknown App and for any bad nonce: the answer
  // never says which it was.
  "attestation-refused": {
    status: 400,
    title: "Attestation refused",
    detail: "The App is unknown, or the nonce is unknown, used or expired. Request a new challenge.",
  },
  "attestation-payload-too-large": {
    status: 413,
    type: "payload-too-large",
    title: "Payload too large",
    detail: `The request body is larger than ${ATTEST_BODY_BYTES_MAX} bytes.`,
  },
  // Slice 19: the two bodies that may carry a component list.
  "inventory-payload-too-large": {
    status: 413,
    type: "payload-too-large",
    title: "Payload too large",
    detail: `The request body is larger than ${EXPOSURE_LIMITS.componentsBytesMax} bytes.`,
  },
  "build-payload-too-large": {
    status: 413,
    type: "payload-too-large",
    title: "Payload too large",
    detail: `The Manifest may be at most ${BUILD_LIMITS.manifestBytesMax} bytes and the component list at most ${EXPOSURE_LIMITS.componentsBytesMax} bytes.`,
  },
  // Slice 12a: an Assessment request carries the protected artifact as base64.
  "assessment-payload-too-large": {
    status: 413,
    type: "payload-too-large",
    title: "Payload too large",
    detail: `The artifact may be at most ${ASSESSMENT_LIMITS.artifactBytesMax} bytes decoded, in at most ${ASSESSMENT_LIMITS.filesMax} files.`,
  },
  // Slice 19 review (A7, M4): a Shield key sends at most 5 inventories at once, then 1 per minute.
  "too-many-inventories": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: "Too many inventories from this key. Try again after the time in Retry-After.",
  },
  // Slice 11: an Organization runs at most 6 Policy simulations a minute.
  "too-many-simulations": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${SIMULATION_LIMITS.perMinute} simulations a minute per Organization. Try again after the time in Retry-After.`,
  },
  // Slice 14: Verified Targets.
  "too-many-verifications": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${TARGET_LIMITS.verifyAttemptsPerHour} verification attempts per host and ${TARGET_LIMITS.verifyAttemptsPerOrganizationPerHour} per Organization per hour. Try again after the time in Retry-After.`,
  },
  // Slice 06b: confirmation mails per address per UTC day (all Organizations), and the public confirmation endpoint.
  // Neither text names an address.
  "too-many-confirmations": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${ALERT_EMAIL_LIMITS.confirmationMailsPerAddressPerDay} confirmation mails per address and ${ALERT_EMAIL_LIMITS.confirmationMailsPerOrganizationPerDay} in all per Organization per day. Try again after the time in Retry-After.`,
  },
  "too-many-email-channels": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${ALERT_EMAIL_LIMITS.emailChannelsPerOrganizationPerDay} email channels can be created per Organization per day. Try again after the time in Retry-After.`,
  },
  "too-many-confirm-requests": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: "Too many confirmation requests. Try again after the time in Retry-After.",
  },
  // Slice 18a review (F2): verification and export read a whole chain.
  "too-many-audit-reads": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    // Shared by audit verifications and exports, Organization exports and usage reads (slice 17a): a neutral text.
    detail: "Too many reads for this Organization. Try again after the time in Retry-After.",
  },
  // Slice 18b: every key of an Organization whose deletion is pending, except on the deletion status, its
  // cancellation and the export.
  "organization-deletion-pending": {
    status: 403,
    title: "Organization deletion pending",
    detail:
      "This Organization is scheduled for deletion. Until the deletion is cancelled, only its status (GET /v1/organization/deletion), its cancellation (DELETE /v1/organization/deletion) and the export (GET /v1/organization/export) are available.",
  },
  // Slice 15a: Pentest Campaigns. Off unless the operator set AR_PROVE_CAMPAIGNS; stopped by the operator's kill
  // switch; suspended for one Organization; and at most 5 per Organization and 3 per target in 24 hours.
  "campaigns-disabled": {
    status: 403,
    title: "Campaigns are not enabled",
    detail: `Pentest Campaigns are not enabled on this service. The operator turns them on by setting ${CAMPAIGNS_VARIABLE}=1.`,
  },
  // Slice 15b: this service is set to run model Campaigns and its model engine is off. There is no fallback to the
  // stand-in; the operator's view (GET /v1/ops/prove) says why.
  "campaign-model-off": {
    status: 403,
    title: "The model engine is off",
    detail:
      "This service runs Pentest Campaigns with an AI model, and its model engine is not on. No Campaign can be created until the operator turns it on.",
  },
  "campaigns-stopped": {
    status: 403,
    title: "Campaigns are stopped",
    detail: "The operator has stopped all Pentest Campaigns. None can be created until they are re-enabled.",
  },
  "campaigns-suspended": {
    status: 403,
    title: "Campaigns are suspended",
    detail: "The operator has suspended Pentest Campaigns for this Organization.",
  },
  "too-many-campaigns": {
    status: 429,
    type: "too-many-requests",
    title: "Too many requests",
    detail: `At most ${CAMPAIGN_LIMITS.createdPerOrganizationPerDay} Campaigns per Organization and ${CAMPAIGN_LIMITS.createdPerTargetPerDay} per target in 24 hours. Try again after the time in Retry-After.`,
  },
  "too-many-attestations": {
    status: 429,
    title: "Too many requests",
    detail: "Too many attestation requests. Try again in a minute.",
  },
  // Slice 18i, step D (D-202): the App's Guard is turned off; no attestation is issued until it is on again. 403, as
  // the other switched-off features (`campaigns-disabled`, `campaigns-stopped`): a 5xx would count against SLO-01 and
  // make the switch look like an outage (review M1). Guard 0.1.0 stops on any answer that is not `ok`.
  "guard-disabled": {
    status: 403,
    title: "Guard is disabled",
    detail: "Guard is turned off for this App. No attestation is issued until it is turned on again.",
  },
} as const satisfies Record<string, { status: number; title: string; detail?: string; type?: string }>;

export type ProblemKind = keyof typeof PROBLEMS;

/**
 * The 409s of containment and the allowlist: still type `conflict`, with the protocol's `reason` member for
 * clients and a fixed text per reason for people. The keys are exactly `CONFLICT_REASONS`: a reason added
 * there without a text here does not compile. No text names a hash, an address, a prefix or a range.
 */
export const CONFLICT_DETAILS: Readonly<Record<ConflictReason, string>> = {
  "incident-resolved": "The Incident is resolved. A resolved Incident cannot be contained.",
  "actor-unknown": "The Actor is not among the Events of this Incident.",
  "prefix-allowlisted":
    "The network overlaps a range on the allowlist, so it cannot be blocked. Block an Actor instead.",
  "containment-limit": `This App and Environment already has ${CONTAINMENT_LIMITS.activePerAppEnv} active blocks. Lift one first.`,
  "containment-ended": "The block has already expired or been lifted.",
  "allowlist-duplicate": "The range is already on the allowlist.",
  "allowlist-limit": `The allowlist already holds ${CONTAINMENT_LIMITS.allowlistMax} ranges. Remove one first.`,
  "beacon-token-taken":
    "This Build's beacon token is already registered. Harden it again with another seed or version.",
  "containment-not-applicable": "Containment does not apply to this Incident.",
  "target-in-scope":
    "The target is in the scope of the current Rules of Engagement. Sign a new version without it first.",
  "target-limit": `The Organization already has ${TARGET_LIMITS.targetsPerOrganization} targets. Delete one first.`,
  "target-duplicate": "This host is already a target of the Organization.",
  "target-unavailable": "This host cannot be added here. Ask an Owner or Admin of the Organization.",
  "smtp-not-configured": "Email is not available: the service has no SMTP settings. Ask the operator to set them.",
  "recipient-confirmed": "This recipient has already confirmed.",
  "no-confirmed-recipients": "No recipient of this channel has confirmed yet. Alerts go to confirmed recipients only.",
  "artifact-required":
    "No artifact of this Build is kept any more. Send the protected artifact's files with the request.",
  "campaign-active": "This Organization already has a queued or running Campaign. Wait for it to end, or stop it.",
  "campaign-target-not-verified":
    "The target is not verified, or its last ownership check is older than 26 hours. Verify it again first.",
  "campaign-no-rules": "There are no signed Rules of Engagement. Sign them first.",
  "campaign-target-out-of-scope":
    "The target is not in the scope of the current Rules of Engagement. Sign a version that names it first.",
  "campaign-rules-too-old": `The current Rules of Engagement were signed more than ${CAMPAIGN_LIMITS.roeMaxAgeDays} days ago. Sign them again first.`,
  "campaign-intensity-exceeds": "The current Rules of Engagement allow less than the intensity asked for.",
  "campaign-accounts-not-allowed":
    "The current Rules of Engagement do not allow test accounts. Sign a version that allows them, or launch without.",
  "campaign-verification-path-excluded":
    "This target was last verified through the file, and the current Rules of Engagement exclude the file's path (/.well-known/airverse-verification.txt), which its Campaign would fetch at the start. Publish the DNS record and verify the target again, or sign Rules that do not exclude the path.",
  "campaign-ended": "The Campaign has ended or is already being stopped. A stop is final.",
  "safe-mode-held-by-operator":
    "The Airverse operator holds this App Environment's safe mode. Only the operator can lift it; contact support.",
  "guard-switch-held-by-operator":
    "The Airverse operator set this App's Guard level. Only the operator can change it; contact support.",
  "organization-claimed": "This Organization already has an owner. Ask its owner to add you instead.",
  "invitation-limit": `This Organization already has ${AUTH_LIMITS.invitationsPerOrganization} pending invitations. Revoke one first.`,
  "already-member": "A person with this address is already a member of this Organization.",
  "last-owner": "An Organization keeps at least one Owner. Make another member an Owner first.",
  "passkey-limit": "This account already has the most passkeys it may have. Remove one first.",
  "passkey-exists": "This passkey is already registered.",
  "member-in-other-organization":
    "This person is also a member of another Organization, and a passkey belongs to the person. They cannot be reset from here.",
  "member-has-organization-access":
    "This person already has a role in the whole Organization. Only a Member, who has none, is given access to one App at a time.",
  "member-is-self": "This is your own account. Change your passkeys on the Security page.",
  "key-limit": "This Organization already has the most active admin keys it may have. Revoke one first.",
};

/**
 * An `application/problem+json` response of the given kind. `errors` lists the invalid values of a 400. A
 * `conflict` may name its reason, whose fixed text replaces the generic one. A `validation` problem that refuses the
 * reason header carries its `code` (slice 18a, `AUDIT_REASON_ERROR_CODES`).
 */
export function problem(
  c: Context,
  kind: ProblemKind,
  errors?: ProblemError[],
  reason?: ConflictReason,
  code?: AuditReasonErrorCode,
): Response {
  const definition: {
    status: (typeof PROBLEMS)[ProblemKind]["status"];
    title: string;
    detail?: string;
    type?: string;
  } = PROBLEMS[kind];
  const named = kind === "conflict" ? reason : undefined;
  const detail = named === undefined ? definition.detail : CONFLICT_DETAILS[named];
  const document: Problem = {
    type: TYPE_BASE + (definition.type ?? kind),
    title: definition.title,
    status: definition.status,
    ...(detail === undefined ? {} : { detail }),
    ...(errors === undefined ? {} : { errors }),
    ...(named === undefined ? {} : { reason: named }),
    ...(kind === "validation" && code !== undefined ? { code } : {}),
  };
  if (kind === "unauthorized") c.header("WWW-Authenticate", "Bearer");
  if (kind === "method-not-allowed") c.header("Allow", "GET");
  return c.body(JSON.stringify(document), definition.status, { "Content-Type": "application/problem+json" });
}
