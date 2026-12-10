import "server-only";

// Slice 24a: the credential the API client takes in place of a key, for a member acting in one Organization.

/** `<session token>:<organization id>`. */
const CREDENTIAL = /^(ars_[A-Za-z0-9_-]{43}):(org_[0-9a-f]{24})$/;

/**
 * The credential of a member acting in one Organization, as the API client takes it in place of a key: it sends the
 * token as `Authorization: Bearer` and the Organization as `X-Airverse-Organization`. Server-only, like the token.
 */
export function memberCredential(token: string, organizationId: string): string {
  return `${token}:${organizationId}`;
}

/** The token and the Organization of a member credential; null for anything else (an admin key, a bare token). */
export function parseMemberCredential(credential: string): { token: string; organizationId: string } | null {
  const match = CREDENTIAL.exec(credential);
  return match === null ? null : { token: match[1] as string, organizationId: match[2] as string };
}
