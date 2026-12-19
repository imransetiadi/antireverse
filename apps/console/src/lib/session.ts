import "server-only";
import { ID_PATTERNS, SESSION_TOKEN_PATTERN } from "@antireverse/protocol";
import { cookies } from "next/headers";
import { memberCredential } from "./credential.ts";

export { memberCredential, parseMemberCredential } from "./credential.ts";

// Slice 24a: a person signs in by email and code. The Console keeps two cookies: the member's session token, and the
// Organization they chose to act in. Both are httpOnly and never rendered. The admin key is no longer a sign-in.

/** The session cookie. Its value is the member's session token (`ars_…`), so it is httpOnly and never rendered. */
export const SESSION_COOKIE = "ar_session";

/** The Organization the member acts in (`org_…`). Checked by the API on every call: membership is never assumed. */
export const ORGANIZATION_COOKIE = "ar_org";

/** Seven days: the API's longest session. The API ends it sooner after 12 hours without use. */
export const SESSION_MAX_AGE_SECONDS = 604_800;

interface CookieJar {
  get(name: string): { value: string } | undefined;
}

/** A cookie's value when it has the given shape; anything else counts as no cookie. */
function shaped(jar: CookieJar, name: string, pattern: RegExp): string | undefined {
  const value = jar.get(name)?.value;
  return value !== undefined && pattern.test(value) ? value : undefined;
}

/** The session token in these cookies, or undefined. A Route Handler passes `request.cookies`. */
export function sessionTokenIn(jar: CookieJar): string | undefined {
  return shaped(jar, SESSION_COOKIE, SESSION_TOKEN_PATTERN);
}

/** The member credential in these cookies (token and chosen Organization), or undefined when either is missing. */
export function credentialIn(jar: CookieJar): string | undefined {
  const token = sessionTokenIn(jar);
  const organizationId = shaped(jar, ORGANIZATION_COOKIE, ID_PATTERNS.org);
  return token === undefined || organizationId === undefined ? undefined : memberCredential(token, organizationId);
}

/**
 * The credential of the current request for the admin routes — the member's token with the Organization they chose
 * — or undefined without a session or without a chosen Organization.
 */
export async function readSession(): Promise<string | undefined> {
  return credentialIn(await cookies());
}

/** The session token of the current request, or undefined. For the routes of a person (`/v1/me`, sign-out). */
export async function readSessionToken(): Promise<string | undefined> {
  return sessionTokenIn(await cookies());
}

/** The Organization the member chose, or undefined. */
export async function readChosenOrganization(): Promise<string | undefined> {
  return shaped(await cookies(), ORGANIZATION_COOKIE, ID_PATTERNS.org);
}

const OPTIONS = () =>
  ({
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    secure: process.env.NODE_ENV === "production",
    maxAge: SESSION_MAX_AGE_SECONDS,
  }) as const;

/** Stores the session token, and forgets any Organization chosen before. Only a Server Action may call this. */
export async function writeSession(token: string): Promise<void> {
  const jar = await cookies();
  jar.set(SESSION_COOKIE, token, OPTIONS());
  jar.delete(ORGANIZATION_COOKIE);
}

/** Replaces the session token after a rotation, keeping the Organization chosen. Only a Server Action may call this. */
export async function replaceSessionToken(token: string): Promise<void> {
  (await cookies()).set(SESSION_COOKIE, token, OPTIONS());
}

/** Stores the Organization the member acts in. Only a Server Action may call this. */
export async function writeChosenOrganization(organizationId: string): Promise<void> {
  (await cookies()).set(ORGANIZATION_COOKIE, organizationId, OPTIONS());
}

/** Ends the session: both cookies. Only a Server Action or a Route Handler may call this. */
export async function clearSession(): Promise<void> {
  const jar = await cookies();
  jar.delete(SESSION_COOKIE);
  jar.delete(ORGANIZATION_COOKIE);
}
