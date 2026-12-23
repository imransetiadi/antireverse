import "server-only";
import type { MemberRole, Organization, OrganizationDeletion } from "@antireverse/protocol";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { ApiError, DeletionPendingError, getDeletionStatus, getMe, getOrganization, UnauthorizedError } from "./api.ts";
import { ROUTES } from "./routes.ts";
import { readSession, readSessionToken } from "./session.ts";

/**
 * The Organization of a session with the signed-in person's id and the role they hold in it, when these could be read
 * (slice 26h3).
 */
export type SessionOrganization = Organization & { role?: MemberRole; person?: string };

export interface Session {
  /**
   * The credential of the admin routes: the member's session token with the Organization they chose (slice 24a).
   * Server-only: never pass it to a Client Component.
   */
  key: string;
  organization: SessionOrganization;
}

/**
 * The credential of the request, or a redirect: without a session to sign-in, with a session but no Organization
 * chosen to `/`, where the member chooses, creates or claims one (slice 24a).
 */
async function requireCredential(): Promise<string> {
  const key = await readSession();
  if (key) return key;
  redirect((await readSessionToken()) ? ROUTES.home : ROUTES.signIn);
}

/**
 * A member who no longer belongs to the chosen Organization (403 `forbidden`, slice 24a) chooses again on `/`; the
 * API never says whether the Organization exists.
 */
function leftOrganization(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403 && !(error instanceof DeletionPendingError);
}

/** The Organization as the API names it, with the person's role in it when that could be read. */
async function organizationOf(key: string): Promise<SessionOrganization> {
  const { organization } = await getOrganization(key);
  return { ...organization, ...(await personIn(organization.id)) };
}

/**
 * The signed-in person and their role in the Organization, to shape the navigation (slice 26h3). Only a hint for the
 * screen: the API decides what is allowed. Empty when it cannot be read (a legacy admin key has no session token).
 */
async function personIn(organizationId: string): Promise<{ role?: MemberRole; person?: string }> {
  const token = await readSessionToken();
  if (!token) return {};
  try {
    const { user, organizations } = await getMe(token);
    const role = organizations.find((entry) => entry.id === organizationId)?.role;
    return role === undefined ? { person: user.id } : { person: user.id, role };
  } catch {
    return {};
  }
}

/**
 * The session guard of every signed-in page. Call it first in an async Server Component with no Suspense
 * boundary and no loading.tsx above it, so that the redirect is a real 307.
 * No session → sign-in; no Organization chosen, or one the member left → `/`. A session the API no longer accepts →
 * sign-in. An Organization pending deletion (slice 18b) → Data
 * controls, which says why the other pages are unavailable. Any other failure reaches the error screen.
 */
export async function requireSession(): Promise<Session> {
  const key = await requireCredential();
  try {
    return { key, organization: await organizationOf(key) };
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (leftOrganization(error)) redirect(ROUTES.chooseOrganization);
    if (error instanceof DeletionPendingError) redirect(ROUTES.dataControls({ blocked: true }));
    throw error;
  }
}

/** The session of Data controls (slice 18b): the Organization, or — while its deletion is pending — that deletion. */
export type DeletionSession =
  | { key: string; organization: SessionOrganization; deletion: null }
  | { key: string; organization: null; deletion: OrganizationDeletion };

/**
 * The session guard of the one page that stays open while a deletion is pending. Without a pending deletion it costs
 * the same calls as `requireSession`; with one, the API refuses to name the Organization and the deletion is read
 * instead. No session → sign-in, no Organization chosen → `/`; a session the API no longer accepts → sign-in. A Member
 * may not read the deletion: they go to `/`, which says why the Organization does not open (slice 26i).
 */
export async function requireSessionDuringDeletion(): Promise<DeletionSession> {
  const key = await requireCredential();
  let pending = false;
  try {
    try {
      return { key, organization: await organizationOf(key), deletion: null };
    } catch (error) {
      if (!(error instanceof DeletionPendingError)) throw error;
      pending = true;
    }
    const { deletion } = await getDeletionStatus(key);
    // Cancelled between the two calls: the Organization can be read again.
    if (deletion === null) return { key, organization: await organizationOf(key), deletion: null };
    return { key, organization: null, deletion };
  } catch (error) {
    if (error instanceof UnauthorizedError) redirect(ROUTES.signInExpired);
    if (leftOrganization(error)) redirect(pending ? ROUTES.organizationClosed : ROUTES.chooseOrganization);
    throw error;
  }
}

/**
 * True while the page is rendered as the answer to a Server Action. A Server Action that sets a cookie
 * makes Next.js re-render the current page inside the same POST; a page that shows a result once must
 * not redirect away during that render. Pages are otherwise only ever requested with GET.
 */
export async function isActionRequest(): Promise<boolean> {
  const requestHeaders = await headers();
  if (requestHeaders.has("next-action")) return true;
  const contentType = requestHeaders.get("content-type") ?? "";
  return contentType.startsWith("multipart/form-data") || contentType.startsWith("application/x-www-form-urlencoded");
}
