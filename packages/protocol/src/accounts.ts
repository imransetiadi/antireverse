// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
// Slice 24a: user accounts. A person signs in with a one-time code mailed to their address and holds a session token;
// a member of an Organization acts in it with that token and the Organization's id in `ORGANIZATION_HEADER`.
import { z } from "zod";
import { ADMIN_KEY_PATTERN, ENVIRONMENTS, ID_PATTERNS, LIMITS, SESSION_TOKEN_PATTERN } from "./constants.ts";
import { EmailAddressSchema } from "./incidents.ts";
import { isoDateTime } from "./shared.ts";

/** The limits of sign-in and sessions. */
export const AUTH_LIMITS = Object.freeze({
  /** A one-time code is good for 10 minutes. */
  codeTtlSeconds: 600,
  /** Wrong guesses of one code before it is spent. */
  codeAttempts: 5,
  /** Codes mailed to one address per rolling hour. */
  codesPerAddressPerHour: 5,
  /** Codes mailed in a rolling day across every address, unless `AR_AUTH_CODES_PER_DAY` says otherwise. */
  codesPerDayDefault: 1_000,
  /** Codes mailed to one address in a rolling day, unless `AR_AUTH_CODES_PER_ADDRESS_PER_DAY` says otherwise. */
  codesPerAddressPerDayDefault: 10,
  /**
   * Codes asked for from one client network (IPv4 /24, IPv6 /48) in a rolling day, unless
   * `AR_AUTH_CODES_PER_CLIENT_PER_DAY` says otherwise. It keeps one network from spending the service's daily cap.
   */
  codesPerClientPerDayDefault: 30,
  /** A session unused for 12 hours ends. */
  sessionIdleSeconds: 12 * 3_600,
  /** A session ends 7 days after sign-in, used or not. */
  sessionAbsoluteSeconds: 7 * 86_400,
  /** An invitation is good for 7 days (slice 24c1). */
  invitationTtlSeconds: 7 * 86_400,
  /** Pending invitations of one Organization, at most. */
  invitationsPerOrganization: 50,
  /** Active (not revoked, not expired) admin keys of one Organization, at most (slice 24c2). */
  adminKeysPerOrganization: 20,
  /** The longest name of an admin key. */
  keyNameMax: 64,
  /** The longest an admin key may live, in days, when it is given an expiry. */
  keyExpiryMaxDays: 365,
  /** Passkeys one member may hold (slice 24b). */
  passkeysPerUser: 10,
  /** A passkey ceremony's challenge is good for 5 minutes. */
  challengeTtlSeconds: 300,
  /** A step-up lasts 10 minutes. */
  stepUpSeconds: 600,
});

/**
 * The request header in which a caller on loopback (the Console) forwards the address of the visitor it asks a sign-in
 * code for. The API reads it on `POST /v1/auth/email/start` only, and only from a loopback peer; from any other peer,
 * and when it is not one address, the peer's own address counts.
 */
export const CLIENT_ADDRESS_HEADER = "X-Airverse-Client-Address";

/** The request header that names the Organization a signed-in member acts in. */
export const ORGANIZATION_HEADER = "X-Airverse-Organization";

/** A one-time sign-in code: six decimal digits. Only its hash is stored. */
export const EMAIL_CODE_PATTERN = /^[0-9]{6}$/;

/**
 * The roles of a member (slice 24c1). The Owner may do everything and manages the members; the Admin may do everything
 * else an admin key may; the Viewer reads and changes nothing. The Member (slice 26a) has no access by itself: an Owner
 * grants one App at a time, as `admin` or `viewer` (`APP_ROLES`), and nothing outside those Apps is open to them.
 */
export const MEMBER_ROLES = Object.freeze(["owner", "admin", "viewer", "member"] as const);
export type MemberRole = (typeof MEMBER_ROLES)[number];
/** The roles an invitation can give: nobody is invited as an Owner, an Owner promotes a member. */
export const INVITABLE_ROLES = Object.freeze(["admin", "viewer", "member"] as const);
export type InvitableRole = (typeof INVITABLE_ROLES)[number];

/** The roles an Owner can grant a Member on one App (slice 26a): `viewer` reads, `admin` reads and writes there. */
export const APP_ROLES = Object.freeze(["admin", "viewer"] as const);
export type AppRole = (typeof APP_ROLES)[number];

/** The most Apps one invitation can carry grants for. */
export const INVITATION_GRANTS_MAX = 50;
/** One grant an invitation carries (slice 26d): a role on one App, made when the person joins as a `member`. */
export const InvitationGrantSchema = z
  .object({ app_id: z.string().regex(ID_PATTERNS.app), role: z.enum(APP_ROLES) })
  .strict();
export type InvitationGrant = z.infer<typeof InvitationGrantSchema>;

/** An address as a person types it to sign in: trimmed and lower-cased, then the rule of `EmailAddressSchema`. */
export const SignInEmailSchema = z.string().trim().toLowerCase().pipe(EmailAddressSchema);

/** Body of `POST /v1/auth/email/start`. */
export const EmailStartRequestSchema = z.object({ email: SignInEmailSchema }).strict();
export type EmailStartRequest = z.infer<typeof EmailStartRequestSchema>;

/** Body of `POST /v1/auth/email/verify`. */
export const EmailVerifyRequestSchema = z
  .object({ email: SignInEmailSchema, code: z.string().regex(EMAIL_CODE_PATTERN, "Expected the six-digit code.") })
  .strict();
export type EmailVerifyRequest = z.infer<typeof EmailVerifyRequestSchema>;

const UserSchema = z.object({ id: z.string().regex(ID_PATTERNS.usr), email: EmailAddressSchema });

/** 200 of `POST /v1/auth/email/verify`. `session.token` is returned exactly once. */
export const SessionResponseSchema = z.object({
  session: z.object({ token: z.string().regex(SESSION_TOKEN_PATTERN), expires_at: isoDateTime() }),
  user: UserSchema,
});
export type SessionResponse = z.infer<typeof SessionResponseSchema>;

/** One Organization a user is a member of, with the user's role in it. */
export const MembershipSchema = z.object({
  id: z.string().regex(ID_PATTERNS.org),
  name: z.string().min(1).max(LIMITS.nameMax),
  role: z.enum(MEMBER_ROLES),
});
export type Membership = z.infer<typeof MembershipSchema>;

/** 200 of `GET /v1/me`: the signed-in user and every Organization they are a member of. */
export const MeResponseSchema = z.object({
  user: UserSchema.extend({ created_at: isoDateTime() }),
  organizations: z.array(MembershipSchema),
  invitations: z.array(z.lazy(() => MyInvitationSchema)),
});
export type MeResponse = z.infer<typeof MeResponseSchema>;

/** An invitation to the signed-in user's own address, as `GET /v1/me` lists it (slice 24c1). */
export const MyInvitationSchema = z.object({
  id: z.string().regex(ID_PATTERNS.inv),
  organization: z.object({ id: z.string().regex(ID_PATTERNS.org), name: z.string().min(1).max(LIMITS.nameMax) }),
  role: z.enum(INVITABLE_ROLES),
  created_at: isoDateTime(),
  expires_at: isoDateTime(),
});
export type MyInvitation = z.infer<typeof MyInvitationSchema>;

/** Body of `POST /v1/me/organizations`. 201: `CreateOrganizationResponse` (its first admin key, once). */
export const CreateMyOrganizationRequestSchema = z.object({ name: z.string().trim().min(1).max(LIMITS.nameMax) });
export type CreateMyOrganizationRequest = z.infer<typeof CreateMyOrganizationRequestSchema>;

/** Body of `POST /v1/me/organizations/claim`: an admin key of an Organization made before user accounts. */
export const ClaimOrganizationRequestSchema = z
  .object({ admin_key: z.string().regex(ADMIN_KEY_PATTERN, "Expected an admin key.") })
  .strict();
export type ClaimOrganizationRequest = z.infer<typeof ClaimOrganizationRequestSchema>;

/** 200 of `POST /v1/me/organizations/claim`. */
export const ClaimOrganizationResponseSchema = z.object({ organization: MembershipSchema });
export type ClaimOrganizationResponse = z.infer<typeof ClaimOrganizationResponseSchema>;

/** 200 of `GET /v1/members`. */
export const MembersResponseSchema = z.object({
  members: z.array(
    z.object({
      user_id: z.string().regex(ID_PATTERNS.usr),
      email: EmailAddressSchema,
      role: z.enum(MEMBER_ROLES),
      created_at: isoDateTime(),
    }),
  ),
});
export type MembersResponse = z.infer<typeof MembersResponseSchema>;

/** An invitation as its Organization's members see it (slice 24c1). */
export const InvitationSchema = z.object({
  id: z.string().regex(ID_PATTERNS.inv),
  email: EmailAddressSchema,
  role: z.enum(INVITABLE_ROLES),
  /** The App grants a `member` gets on joining; empty for every other role. */
  grants: z.array(InvitationGrantSchema).max(INVITATION_GRANTS_MAX),
  invited_by: z.string().regex(ID_PATTERNS.usr),
  created_at: isoDateTime(),
  expires_at: isoDateTime(),
});
export type Invitation = z.infer<typeof InvitationSchema>;

/** Body of `POST /v1/members/invitations`. 201: `CreateInvitationResponse`. */
export const CreateInvitationRequestSchema = z
  .object({
    email: SignInEmailSchema,
    role: z.enum(INVITABLE_ROLES),
    /** Only a `member` carries grants (slice 26d); each App at most once. */
    grants: z.array(InvitationGrantSchema).max(INVITATION_GRANTS_MAX).default([]),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.role !== "member" && value.grants.length > 0)
      ctx.addIssue({ code: "custom", path: ["grants"], message: "Only a Member is invited with App grants." });
    if (new Set(value.grants.map((grant) => grant.app_id)).size !== value.grants.length)
      ctx.addIssue({ code: "custom", path: ["grants"], message: "Each App appears once." });
  });
export type CreateInvitationRequest = z.infer<typeof CreateInvitationRequestSchema>;

export const CreateInvitationResponseSchema = z.object({ invitation: InvitationSchema });
export type CreateInvitationResponse = z.infer<typeof CreateInvitationResponseSchema>;

/** 200 of `GET /v1/members/invitations`. */
export const InvitationsResponseSchema = z.object({ invitations: z.array(InvitationSchema) });
export type InvitationsResponse = z.infer<typeof InvitationsResponseSchema>;

/** Body of `PATCH /v1/members/:userId`. */
export const ChangeRoleRequestSchema = z.object({ role: z.enum(MEMBER_ROLES) }).strict();
export type ChangeRoleRequest = z.infer<typeof ChangeRoleRequestSchema>;

// --- Slice 26a: roles per App -------------------------------------------------------------------------------------

/** Body of `PUT /v1/members/:userId/apps/:appId`. */
export const SetAppGrantRequestSchema = z.object({ role: z.enum(APP_ROLES) }).strict();
export type SetAppGrantRequest = z.infer<typeof SetAppGrantRequestSchema>;

/** One grant: the Member's role on one App. */
export const AppGrantSchema = z.object({
  app_id: z.string().regex(ID_PATTERNS.app),
  role: z.enum(APP_ROLES),
  created_at: isoDateTime(),
});
export type AppGrant = z.infer<typeof AppGrantSchema>;

/** 200 of `PUT /v1/members/:userId/apps/:appId`. */
export const AppGrantResponseSchema = z.object({ grant: AppGrantSchema });
export type AppGrantResponse = z.infer<typeof AppGrantResponseSchema>;

/** 200 of `GET /v1/members/:userId/apps`: the Member's grants, oldest first. */
export const AppGrantsResponseSchema = z.object({ grants: z.array(AppGrantSchema) });
export type AppGrantsResponse = z.infer<typeof AppGrantsResponseSchema>;

/** 200 of `POST /v1/me/invitations/:id/accept`: the Organization joined and the role held in it. */
export const AcceptInvitationResponseSchema = z.object({ organization: MembershipSchema });
export type AcceptInvitationResponse = z.infer<typeof AcceptInvitationResponseSchema>;

// --- Slice 24c2: the API keys page --------------------------------------------------------------------------------

const KeyNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(AUTH_LIMITS.keyNameMax)
  .refine((name) => !name.includes("\u0000"), "A name cannot hold a NUL character.");

/** A key as the API keys page lists it: never the key itself, only what stays visible of it. */
export const ApiKeySchema = z.object({
  id: z.string().regex(ID_PATTERNS.key),
  kind: z.enum(["admin", "shield"]),
  name: z.string().nullable(),
  prefix: z.string().min(1).max(16),
  last4: z.string().length(4),
  /** A Shield key's App and Environment; an admin key's App when it was made for one (slice 26g), else null. */
  app_id: z.string().regex(ID_PATTERNS.app).nullable(),
  environment: z.enum(ENVIRONMENTS).nullable(),
  created_at: isoDateTime(),
  /** The member who made the key; null for a key made before slice 24c2 or with the Organization. */
  created_by: z.string().regex(ID_PATTERNS.usr).nullable(),
  expires_at: isoDateTime().nullable(),
  revoked_at: isoDateTime().nullable(),
});
export type ApiKey = z.infer<typeof ApiKeySchema>;

/** 200 of `GET /v1/keys`. */
export const ApiKeysResponseSchema = z.object({ keys: z.array(ApiKeySchema) });
export type ApiKeysResponse = z.infer<typeof ApiKeysResponseSchema>;

/** Body of `POST /v1/keys`. 201: `CreateApiKeyResponse`. */
export const CreateApiKeyRequestSchema = z
  .object({
    name: KeyNameSchema,
    expires_in_days: z.number().int().min(1).max(AUTH_LIMITS.keyExpiryMaxDays).optional(),
    /** Make the key for one App of the Organization (slice 26g): it then reaches that App only. */
    app_id: z.string().regex(ID_PATTERNS.app).optional(),
  })
  .strict();
export type CreateApiKeyRequest = z.infer<typeof CreateApiKeyRequestSchema>;

/** 201 of `POST /v1/keys`. `admin_key.key` is returned exactly once. */
export const CreateApiKeyResponseSchema = z.object({
  admin_key: ApiKeySchema.extend({ key: z.string().regex(ADMIN_KEY_PATTERN) }),
});
export type CreateApiKeyResponse = z.infer<typeof CreateApiKeyResponseSchema>;

// --- Slice 24b: passkeys and step-up ------------------------------------------------------------------------------

/** A base64url text as a browser's WebAuthn API hands it over (ArrayBuffers are encoded by the Console). */
const Base64UrlSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]+$/)
  .max(8_192);

/** A passkey as the member's list shows it: never anything of the key itself. */
export const PasskeySchema = z.object({
  id: z.string().regex(ID_PATTERNS.pk),
  name: z.string().min(1).max(AUTH_LIMITS.keyNameMax),
  created_at: isoDateTime(),
  last_used_at: isoDateTime().nullable(),
});
export type Passkey = z.infer<typeof PasskeySchema>;

/** 200 of `GET /v1/me/passkeys`. */
export const PasskeysResponseSchema = z.object({
  passkeys: z.array(PasskeySchema),
  /** Slice 24e: the operator requires passkeys and this person is an Owner or Admin somewhere. */
  required: z.boolean(),
});
export type PasskeysResponse = z.infer<typeof PasskeysResponseSchema>;

/** 200 of `POST /v1/me/passkeys/options`: what the browser's `navigator.credentials.create` needs. */
export const PasskeyRegistrationOptionsSchema = z.object({
  challenge: Base64UrlSchema,
  rp: z.object({ id: z.string(), name: z.string() }),
  user: z.object({ id: Base64UrlSchema, name: z.string(), display_name: z.string() }),
  /** Credential ids the member already has, so that the browser does not register the same authenticator twice. */
  exclude_credentials: z.array(Base64UrlSchema),
});
export type PasskeyRegistrationOptions = z.infer<typeof PasskeyRegistrationOptionsSchema>;

/** Body of `POST /v1/me/passkeys`. 201: `{ passkey }`. */
export const RegisterPasskeyRequestSchema = z
  .object({
    name: KeyNameSchema,
    id: Base64UrlSchema,
    client_data_json: Base64UrlSchema,
    attestation_object: Base64UrlSchema,
  })
  .strict();
export type RegisterPasskeyRequest = z.infer<typeof RegisterPasskeyRequestSchema>;
export const RegisterPasskeyResponseSchema = z.object({ passkey: PasskeySchema });
export type RegisterPasskeyResponse = z.infer<typeof RegisterPasskeyResponseSchema>;

/** A live session of the member as their list shows it: never the token. `current` marks the one asking. */
export const SessionInfoSchema = z.object({
  id: z.string().regex(ID_PATTERNS.ses),
  created_at: isoDateTime(),
  last_used_at: isoDateTime(),
  expires_at: isoDateTime(),
  current: z.boolean(),
});
export type SessionInfo = z.infer<typeof SessionInfoSchema>;

/** 200 of `GET /v1/me/sessions`. */
export const SessionsResponseSchema = z.object({ sessions: z.array(SessionInfoSchema) });
export type SessionsResponse = z.infer<typeof SessionsResponseSchema>;

/** 200 of `POST /v1/me/sessions/revoke-others`: how many other sessions ended. */
export const RevokeOthersResponseSchema = z.object({ revoked: z.number().int().min(0) });
export type RevokeOthersResponse = z.infer<typeof RevokeOthersResponseSchema>;

/** 200 of `POST /v1/me/session/rotate`: the same session under a new token (shown once); the old token is dead. */
export const RotateSessionResponseSchema = z.object({
  session: z.object({ token: z.string().regex(SESSION_TOKEN_PATTERN), expires_at: isoDateTime() }),
});
export type RotateSessionResponse = z.infer<typeof RotateSessionResponseSchema>;

/** 200 of `POST /v1/auth/passkey/options` (slice 24g): what a discoverable `navigator.credentials.get` needs. */
export const PasskeySignInOptionsSchema = z.object({ challenge: Base64UrlSchema, rp_id: z.string() });
export type PasskeySignInOptions = z.infer<typeof PasskeySignInOptionsSchema>;

/** Body of `POST /v1/auth/passkey/verify`: an assertion and the user handle the authenticator holds. 200: a session. */
export const PasskeySignInRequestSchema = z
  .object({
    id: Base64UrlSchema,
    client_data_json: Base64UrlSchema,
    authenticator_data: Base64UrlSchema,
    signature: Base64UrlSchema,
    user_handle: Base64UrlSchema,
  })
  .strict();
export type PasskeySignInRequest = z.infer<typeof PasskeySignInRequestSchema>;

/** 200 of `POST /v1/me/step-up/options`: what `navigator.credentials.get` needs. Empty list: no passkey, use a code. */
export const StepUpOptionsSchema = z.object({
  challenge: Base64UrlSchema,
  rp_id: z.string(),
  allow_credentials: z.array(Base64UrlSchema),
});
export type StepUpOptions = z.infer<typeof StepUpOptionsSchema>;

/** Body of `POST /v1/me/step-up`: a passkey assertion. 204. */
export const StepUpAssertionRequestSchema = z
  .object({
    id: Base64UrlSchema,
    client_data_json: Base64UrlSchema,
    authenticator_data: Base64UrlSchema,
    signature: Base64UrlSchema,
  })
  .strict();
export type StepUpAssertionRequest = z.infer<typeof StepUpAssertionRequestSchema>;

/** Body of `POST /v1/me/step-up/code`: the code mailed by `POST /v1/me/step-up/code/start`. 204. */
export const StepUpCodeRequestSchema = z.object({ code: z.string().regex(/^[0-9]{6}$/) }).strict();
export type StepUpCodeRequest = z.infer<typeof StepUpCodeRequestSchema>;

/** `POST /v1/members/:userId/passkeys/reset` (slice 24k): what was removed. */
export const ResetPasskeysResponseSchema = z
  .object({ passkeys_removed: z.number().int().min(0), sessions_ended: z.number().int().min(0) })
  .strict();
export type ResetPasskeysResponse = z.infer<typeof ResetPasskeysResponseSchema>;
