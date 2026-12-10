// Isomorphic: this module is safe for browsers. It must not import a Node built-in.
// Slice 24a: user accounts. A person signs in with a one-time code mailed to their address and holds a session token;
// a member of an Organization acts in it with that token and the Organization's id in `ORGANIZATION_HEADER`.
import { z } from "zod";
import { ADMIN_KEY_PATTERN, ID_PATTERNS, LIMITS, SESSION_TOKEN_PATTERN } from "./constants.ts";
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
 * The roles of a member. Slice 24a has the Owner only: whoever creates or claims the Organization. Admin and Viewer
 * come with invitations (slice 24c).
 */
export const MEMBER_ROLES = Object.freeze(["owner"] as const);
export type MemberRole = (typeof MEMBER_ROLES)[number];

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
});
export type MeResponse = z.infer<typeof MeResponseSchema>;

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
