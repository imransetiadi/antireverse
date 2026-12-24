// @vitest-environment node
import { CLIENT_ADDRESS_HEADER, type PasskeySignInRequest } from "@antireverse/protocol";
import { generateKey, generateSessionToken, newId } from "@antireverse/protocol/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  acceptInvitation,
  ConflictError,
  changeMemberRole,
  claimOrganization,
  createInvitation,
  createMyOrganization,
  declineInvitation,
  getMe,
  getOrganization,
  listMemberApps,
  listMembers,
  passkeySignInOptions,
  RateLimitedError,
  removeMember,
  removeMemberApp,
  revokeInvitation,
  setMemberApp,
  signOutSession,
  startEmailSignIn,
  startStepUpCode,
  UnauthorizedError,
  verifyEmailSignIn,
  verifyPasskeySignIn,
} from "@/lib/api.ts";
import { memberCredential } from "@/lib/session.ts";

// Slice 24a: the API client's calls for user accounts, and the member credential on every admin route.

const token = generateSessionToken();
const organizationId = newId("org");
const userId = newId("usr");
const organization = { id: organizationId, name: "Acme", created_at: "2026-12-10T08:00:00.000Z" };
const fetchMock = vi.fn<typeof fetch>();

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}
function problem(status: number, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ type: "about:blank", title: "Problem", status, ...extra }), {
    status,
    headers: { "content-type": "application/problem+json", ...headers },
  });
}
function lastCall(): { url: string; init: RequestInit; headers: Headers } {
  const call = fetchMock.mock.calls.at(-1);
  if (!call) throw new Error("fetch was not called");
  const init = (call[1] ?? {}) as RequestInit;
  return { url: String(call[0]), init, headers: new Headers(init.headers) };
}
async function caught(promise: Promise<unknown>): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected a rejection");
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("AR_API_URL", "http://api.test:9999");
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("api client — user accounts (slice 24a)", () => {
  it("asks for a sign-in code with the address only, and no credential", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 202 }));
    await startEmailSignIn("ana@example.com", undefined);
    const { url, init, headers } = lastCall();
    expect(url).toBe("http://api.test:9999/v1/auth/email/start");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ email: "ana@example.com" });
    expect(headers.has("authorization")).toBe(false);
  });

  // Slice 61: the API counts networks, or logs a hashed one, on each of these routes. Without the header every
  // visitor of the Console counts as the Console.
  it.each<[string, (address: string | undefined) => Promise<unknown>]>([
    ["/v1/auth/email/start", (address) => startEmailSignIn("ana@example.com", address)],
    ["/v1/auth/email/verify", (address) => verifyEmailSignIn("ana@example.com", "123456", address)],
    ["/v1/auth/passkey/options", (address) => passkeySignInOptions(address)],
    ["/v1/auth/passkey/verify", (address) => verifyPasskeySignIn({} as PasskeySignInRequest, address)],
    ["/v1/me/step-up/code/start", (address) => startStepUpCode(token, address)],
  ])("%s carries the visitor's address it is given, and no header without one", async (path, call) => {
    fetchMock.mockImplementation(async () => problem(503));
    await caught(call("203.0.113.5"));
    expect(new URL(lastCall().url).pathname).toBe(path);
    expect(lastCall().headers.get(CLIENT_ADDRESS_HEADER)).toBe("203.0.113.5");
    await caught(call(undefined));
    expect(lastCall().headers.has(CLIENT_ADDRESS_HEADER)).toBe(false);
  });

  it("names the refusals of a code request: too many codes, and sign-in not set up", async () => {
    fetchMock.mockResolvedValueOnce(problem(429, {}, { "retry-after": "3600" }));
    const limited = await caught(startEmailSignIn("ana@example.com", undefined));
    expect(limited).toBeInstanceOf(RateLimitedError);
    expect((limited as RateLimitedError).retryAfter).toBe(3600);
    fetchMock.mockResolvedValueOnce(problem(503));
    const unavailable = await caught(startEmailSignIn("ana@example.com", undefined));
    expect(unavailable).toBeInstanceOf(ApiError);
    expect((unavailable as ApiError).status).toBe(503);
  });

  it("trades the code for a session, and a refused code is Unauthorized", async () => {
    const answer = {
      session: { token, expires_at: "2026-12-17T08:00:00.000Z" },
      user: { id: userId, email: "ana@example.com" },
    };
    fetchMock.mockResolvedValueOnce(json(200, answer));
    expect(await verifyEmailSignIn("ana@example.com", "123456", undefined)).toEqual(answer);
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ email: "ana@example.com", code: "123456" });
    fetchMock.mockResolvedValueOnce(problem(401));
    expect(await caught(verifyEmailSignIn("ana@example.com", "000000", undefined))).toBeInstanceOf(UnauthorizedError);
  });

  it("sends the bare token, without an Organization, on the routes of a person", async () => {
    fetchMock.mockResolvedValueOnce(
      json(200, {
        user: { id: userId, email: "ana@example.com", created_at: "2026-12-10T08:00:00.000Z" },
        organizations: [{ id: organizationId, name: "Acme", role: "owner" }],
        invitations: [],
      }),
    );
    expect((await getMe(token)).organizations).toEqual([{ id: organizationId, name: "Acme", role: "owner" }]);
    expect(lastCall().url).toBe("http://api.test:9999/v1/me");
    expect(lastCall().headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(lastCall().headers.has("x-airverse-organization")).toBe(false);

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await signOutSession(token);
    expect(lastCall().url).toBe("http://api.test:9999/v1/auth/sign-out");
    expect(lastCall().init.method).toBe("POST");
  });

  it("creates an Organization for the member, whose first admin key comes back once", async () => {
    const admin = generateKey("admin");
    fetchMock.mockResolvedValueOnce(
      json(201, { organization, admin_key: { key: admin.key, prefix: admin.prefix, last4: admin.last4 } }),
    );
    const created = await createMyOrganization(token, { name: "Acme" });
    expect(created.admin_key.key).toBe(admin.key);
    expect(lastCall().url).toBe("http://api.test:9999/v1/me/organizations");
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ name: "Acme" });
  });

  it("claims an Organization with its admin key in the body, and names a claimed one by its reason", async () => {
    const admin = generateKey("admin");
    fetchMock.mockResolvedValueOnce(json(200, { organization: { id: organizationId, name: "Acme", role: "owner" } }));
    expect((await claimOrganization(token, admin.key)).organization.id).toBe(organizationId);
    expect(lastCall().url).toBe("http://api.test:9999/v1/me/organizations/claim");
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ admin_key: admin.key });
    expect(lastCall().headers.get("authorization")).toBe(`Bearer ${token}`);
    fetchMock.mockResolvedValueOnce(problem(409, { reason: "organization-claimed" }));
    const claimed = await caught(claimOrganization(token, admin.key));
    expect(claimed).toBeInstanceOf(ConflictError);
    expect((claimed as ConflictError).reason).toBe("organization-claimed");
  });

  it("sends a member credential as the token and the Organization header on an admin route", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { organization }));
    await getOrganization(memberCredential(token, organizationId));
    const { headers } = lastCall();
    expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(headers.get("x-airverse-organization")).toBe(organizationId);
  });

  it("lists the members of the Organization", async () => {
    const members = [
      { user_id: userId, email: "ana@example.com", role: "owner", created_at: "2026-12-10T08:00:00.000Z" },
    ];
    fetchMock.mockResolvedValueOnce(json(200, { members }));
    expect(await listMembers(memberCredential(token, organizationId))).toEqual({ members });
    expect(lastCall().url).toBe("http://api.test:9999/v1/members");
  });

  it("calls the member and invitation routes with the member credential, and the person's with the bare token", async () => {
    const credential = memberCredential(token, organizationId);
    const invitationId = newId("inv");
    const invitation = {
      id: invitationId,
      email: "guest@example.com",
      role: "viewer",
      grants: [],
      invited_by: userId,
      created_at: "2026-12-18T08:00:00.000Z",
      expires_at: "2026-12-25T08:00:00.000Z",
    };
    fetchMock.mockResolvedValueOnce(json(201, { invitation }));
    expect((await createInvitation(credential, { email: "guest@example.com", role: "viewer" })).invitation.id).toBe(
      invitationId,
    );
    expect(lastCall().url).toBe("http://api.test:9999/v1/members/invitations");
    expect(lastCall().headers.get("x-airverse-organization")).toBe(organizationId);
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ email: "guest@example.com", role: "viewer" });

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await revokeInvitation(credential, invitationId);
    expect(lastCall().init.method).toBe("DELETE");
    expect(lastCall().url).toBe(`http://api.test:9999/v1/members/invitations/${invitationId}`);

    fetchMock.mockResolvedValueOnce(json(200, { member: {} }));
    await changeMemberRole(credential, userId, "admin");
    expect(lastCall().init.method).toBe("PATCH");
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ role: "admin" });

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await removeMember(credential, userId);
    expect(lastCall().url).toBe(`http://api.test:9999/v1/members/${userId}`);

    const appId = newId("app");
    fetchMock.mockResolvedValueOnce(json(200, { grants: [] }));
    expect((await listMemberApps(credential, userId)).grants).toEqual([]);
    expect(lastCall().url).toBe(`http://api.test:9999/v1/members/${userId}/apps`);

    fetchMock.mockResolvedValueOnce(
      json(200, { grant: { app_id: appId, role: "viewer", created_at: "2026-12-10T08:00:00.000Z" } }),
    );
    expect((await setMemberApp(credential, userId, appId, "viewer")).grant.role).toBe("viewer");
    expect(lastCall().init.method).toBe("PUT");
    expect(lastCall().url).toBe(`http://api.test:9999/v1/members/${userId}/apps/${appId}`);
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ role: "viewer" });

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await removeMemberApp(credential, userId, appId);
    expect(lastCall().init.method).toBe("DELETE");

    fetchMock.mockResolvedValueOnce(json(200, { organization: { id: organizationId, name: "Acme", role: "viewer" } }));
    expect((await acceptInvitation(token, invitationId)).organization.role).toBe("viewer");
    expect(lastCall().headers.has("x-airverse-organization")).toBe(false);
    expect(lastCall().headers.get("authorization")).toBe(`Bearer ${token}`);

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await declineInvitation(token, invitationId);
    expect(lastCall().url).toBe(`http://api.test:9999/v1/me/invitations/${invitationId}/decline`);

    fetchMock.mockResolvedValueOnce(problem(409, { reason: "last-owner" }));
    const refused = await caught(removeMember(credential, userId));
    expect(refused).toBeInstanceOf(ConflictError);
    expect((refused as ConflictError).reason).toBe("last-owner");
  });
});
