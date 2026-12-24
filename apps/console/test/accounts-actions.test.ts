// @vitest-environment node
import { generateKey, generateSessionToken, newId } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Slice 24a: signing in by email and code, choosing, creating or claiming an Organization, signing out — through the
// API client and the session cookies replaced by fakes.
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  startEmailSignIn: vi.fn(),
  passkeySignInOptions: vi.fn(),
  verifyPasskeySignIn: vi.fn(),
  verifyEmailSignIn: vi.fn(),
  signOutSession: vi.fn(),
  getMe: vi.fn(),
  createMyOrganization: vi.fn(),
  claimOrganization: vi.fn(),
  createInvitation: vi.fn(),
  revokeInvitation: vi.fn(),
  changeMemberRole: vi.fn(),
  removeMember: vi.fn(),
  resetMemberPasskeys: vi.fn(),
  createAdminKey: vi.fn(),
  passkeyRegistrationOptions: vi.fn(),
  registerPasskey: vi.fn(),
  deletePasskey: vi.fn(),
  stepUpOptions: vi.fn(),
  stepUpWithPasskey: vi.fn(),
  startStepUpCode: vi.fn(),
  stepUpWithCode: vi.fn(),
  revokeAdminKey: vi.fn(),
  acceptInvitation: vi.fn(),
  declineInvitation: vi.fn(),
}));
vi.mock("@/lib/session.ts", () => ({
  readSession: vi.fn(),
  readSessionToken: vi.fn(),
  writeSession: vi.fn(),
  writeChosenOrganization: vi.fn(),
  clearSession: vi.fn(),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/visitor.ts", () => ({ visitorAddress: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import { redirect } from "next/navigation";
import {
  answerInvitationAction,
  changeMemberRoleAction,
  chooseOrganizationAction,
  claimOrganizationAction,
  createOrganizationAction,
  finishPasskeyRegistrationAction,
  finishPasskeySignInAction,
  finishStepUpAction,
  finishStepUpCodeAction,
  inviteMemberAction,
  makeKeyAction,
  removeMemberAction,
  removePasskeyAction,
  resetMemberPasskeysAction,
  revokeInvitationAction,
  revokeKeyAction,
  signInAction,
  signOutAction,
  startPasskeyRegistrationAction,
  startPasskeySignInAction,
  startStepUpAction,
  startStepUpCodeAction,
} from "@/app/actions.ts";
import * as api from "@/lib/api.ts";
import * as session from "@/lib/session.ts";
import * as visitor from "@/lib/visitor.ts";

const token = generateSessionToken();
const userId = newId("usr");
const admin = generateKey("admin");
const organization = { id: newId("org"), name: "Acme", created_at: "2026-12-10T08:00:00.000Z" };
const other = { id: newId("org"), name: "Beta", role: "owner" as const };
const mine = { id: organization.id, name: "Acme", role: "owner" as const };
const user = { id: userId, email: "ana@example.com", created_at: "2026-12-10T08:00:00.000Z" };

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) data.set(name, value);
  return data;
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(redirect).mockImplementation((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  });
});

describe("signInAction — the address", () => {
  it("asks the API for a code for the address, trimmed and lower case, and moves to the code step", async () => {
    vi.mocked(api.startEmailSignIn).mockResolvedValueOnce();
    vi.mocked(visitor.visitorAddress).mockResolvedValueOnce("203.0.113.5");
    const state = await signInAction(null, form({ email: "  Ana@Example.com " }));
    // The visitor's address goes with it: the API counts its network against the daily cap of one network.
    expect(api.startEmailSignIn).toHaveBeenCalledWith("ana@example.com", "203.0.113.5");
    expect(state).toEqual({ step: "code", email: "ana@example.com" });
    expect(session.writeSession).not.toHaveBeenCalled();
  });

  it.each([
    ["an empty value", ""],
    ["no address", "ana"],
    ["two addresses", "a@example.com, b@example.com"],
  ])("refuses %s without calling the API", async (_label, email) => {
    const state = await signInAction(null, form({ email }));
    expect(state).toEqual({ step: "email", email: email.trim().toLowerCase(), message: "Enter your email address." });
    expect(api.startEmailSignIn).not.toHaveBeenCalled();
  });

  it("says when too many codes were asked for, and when sign-in is not set up on this server", async () => {
    vi.mocked(api.startEmailSignIn).mockRejectedValueOnce(new api.RateLimitedError("limited", 3600));
    expect(await signInAction(null, form({ email: "ana@example.com" }))).toEqual({
      step: "email",
      email: "ana@example.com",
      message: "Too many codes were asked for. Wait a while, up to a day, then try again.",
    });
    vi.mocked(api.startEmailSignIn).mockRejectedValueOnce(new api.ApiError("unavailable", 503));
    expect(await signInAction(null, form({ email: "ana@example.com" }))).toEqual({
      step: "email",
      email: "ana@example.com",
      message: "This Airverse server cannot send codes to sign in yet. Its operator needs to set up email.",
    });
    vi.mocked(api.startEmailSignIn).mockRejectedValueOnce(new api.ApiError("unreachable", 0));
    expect(await signInAction(null, form({ email: "ana@example.com" }))).toMatchObject({
      step: "email",
      message: "The Airverse API did not answer. Check that it is running, then try again.",
    });
  });
});

describe("signing in with a passkey (slice 61: the visitor's address goes along)", () => {
  it("asks for a challenge and hands in the answer in the visitor's name", async () => {
    vi.mocked(visitor.visitorAddress).mockResolvedValue("203.0.113.5");
    vi.mocked(api.passkeySignInOptions).mockResolvedValueOnce({ challenge: "AAAA", rp_id: "console.example.com" });
    expect(await startPasskeySignInAction()).toMatchObject({ ok: true });
    expect(api.passkeySignInOptions).toHaveBeenCalledWith("203.0.113.5");
    const answer = {
      id: "AAAA",
      client_data_json: "AAAA",
      authenticator_data: "AAAA",
      signature: "AAAA",
      user_handle: "AAAA",
    };
    vi.mocked(api.verifyPasskeySignIn).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    expect(await finishPasskeySignInAction(answer)).toMatchObject({ ok: false });
    expect(api.verifyPasskeySignIn).toHaveBeenCalledWith(answer, "203.0.113.5");
  });
});

describe("signInAction — the code", () => {
  it("trades the code for a session and opens the one Organization of the member", async () => {
    vi.mocked(api.verifyEmailSignIn).mockResolvedValueOnce({
      session: { token, expires_at: "2026-12-17T08:00:00.000Z" },
      user: { id: userId, email: "ana@example.com" },
    });
    vi.mocked(api.getMe).mockResolvedValueOnce({ user, organizations: [mine], invitations: [] });
    vi.mocked(visitor.visitorAddress).mockResolvedValueOnce("203.0.113.5");
    await expect(signInAction(null, form({ email: "ana@example.com", code: " 123456 " }))).rejects.toThrow(
      "REDIRECT /apps",
    );
    expect(api.verifyEmailSignIn).toHaveBeenCalledWith("ana@example.com", "123456", "203.0.113.5");
    expect(session.writeSession).toHaveBeenCalledWith(token);
    expect(session.writeChosenOrganization).toHaveBeenCalledWith(organization.id);
  });

  it.each([
    ["no Organization", []],
    ["several Organizations", [mine, other]],
  ])("goes to / to choose with %s", async (_label, organizations) => {
    vi.mocked(api.verifyEmailSignIn).mockResolvedValueOnce({
      session: { token, expires_at: "2026-12-17T08:00:00.000Z" },
      user: { id: userId, email: "ana@example.com" },
    });
    vi.mocked(api.getMe).mockResolvedValueOnce({ user, organizations, invitations: [] });
    await expect(signInAction(null, form({ email: "ana@example.com", code: "123456" }))).rejects.toThrow("REDIRECT /");
    expect(redirect).toHaveBeenCalledWith("/");
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });

  it("stores nothing and asks again when the API refuses the code", async () => {
    vi.mocked(api.verifyEmailSignIn).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    expect(await signInAction(null, form({ email: "ana@example.com", code: "000000" }))).toEqual({
      step: "code",
      email: "ana@example.com",
      message: "That code was not accepted. Check it, or ask for a new one.",
    });
    expect(session.writeSession).not.toHaveBeenCalled();
  });

  it("refuses a code that is not six digits without calling the API", async () => {
    expect(await signInAction(null, form({ email: "ana@example.com", code: "12345" }))).toEqual({
      step: "code",
      email: "ana@example.com",
      message: "That code was not accepted. Check it, or ask for a new one.",
    });
    expect(api.verifyEmailSignIn).not.toHaveBeenCalled();
  });

  it("never returns the code or the token in its state", async () => {
    vi.mocked(api.verifyEmailSignIn).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    expect(JSON.stringify(await signInAction(null, form({ email: "ana@example.com", code: "654321" })))).not.toContain(
      "654321",
    );
  });
});

describe("createOrganizationAction", () => {
  it("creates the Organization for the member, opens it, and returns its first admin key once", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.createMyOrganization).mockResolvedValueOnce({ organization, admin_key: admin });
    const state = await createOrganizationAction(null, form({ name: "  Acme  " }));
    expect(api.createMyOrganization).toHaveBeenCalledWith(token, { name: "Acme" });
    expect(session.writeChosenOrganization).toHaveBeenCalledWith(organization.id);
    expect(state).toEqual({ ok: true, organization, adminKey: admin.key });
    expect(redirect).not.toHaveBeenCalled();
  });

  it("requires a signed-in person", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(undefined);
    await expect(createOrganizationAction(null, form({ name: "Acme" }))).rejects.toThrow("REDIRECT /sign-in");
    expect(api.createMyOrganization).not.toHaveBeenCalled();
  });

  it("refuses an empty name without calling the API", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    expect(await createOrganizationAction(null, form({ name: " " }))).toEqual({
      ok: false,
      errors: [{ path: "name", message: "Enter a name." }],
      values: { name: "" },
    });
    expect(api.createMyOrganization).not.toHaveBeenCalled();
  });

  it("goes to sign-in when the session ended", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.createMyOrganization).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    await expect(createOrganizationAction(null, form({ name: "Acme" }))).rejects.toThrow(
      "REDIRECT /sign-in?reason=expired",
    );
  });
});

describe("claimOrganizationAction", () => {
  it("claims the Organization of the admin key, opens it and goes to the Apps", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.claimOrganization).mockResolvedValueOnce({ organization: mine });
    await expect(claimOrganizationAction(null, form({ admin_key: `  ${admin.key}\n` }))).rejects.toThrow(
      "REDIRECT /apps",
    );
    expect(api.claimOrganization).toHaveBeenCalledWith(token, admin.key);
    expect(session.writeChosenOrganization).toHaveBeenCalledWith(organization.id);
  });

  it("refuses a value that is not an admin key without calling the API", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    expect(await claimOrganizationAction(null, form({ admin_key: generateKey("shield", "production").key }))).toEqual({
      ok: false,
      errors: [{ path: "admin_key", message: "That key was not accepted." }],
    });
    expect(api.claimOrganization).not.toHaveBeenCalled();
  });

  it("says when the Organization already has an owner, and when the key is refused", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValue(token);
    vi.mocked(api.claimOrganization).mockRejectedValueOnce(new api.ConflictError("claimed", "organization-claimed"));
    expect(await claimOrganizationAction(null, form({ admin_key: admin.key }))).toEqual({
      ok: false,
      errors: [{ path: "admin_key", message: "This Organization already has an owner. Ask them to add you." }],
    });
    vi.mocked(api.claimOrganization).mockRejectedValueOnce(new api.ApiError("refused", 403));
    expect(await claimOrganizationAction(null, form({ admin_key: admin.key }))).toEqual({
      ok: false,
      errors: [{ path: "admin_key", message: "That key was not accepted." }],
    });
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });

  it("never returns the admin key in its state", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.claimOrganization).mockRejectedValueOnce(new api.ApiError("refused", 403));
    expect(JSON.stringify(await claimOrganizationAction(null, form({ admin_key: admin.key })))).not.toContain(
      admin.key,
    );
  });
});

describe("chooseOrganizationAction", () => {
  it("opens an Organization the member belongs to", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.getMe).mockResolvedValueOnce({ user, organizations: [mine, other], invitations: [] });
    await expect(chooseOrganizationAction(form({ organization: other.id }))).rejects.toThrow("REDIRECT /apps");
    expect(session.writeChosenOrganization).toHaveBeenCalledWith(other.id);
  });

  it("stores nothing for an Organization the member does not belong to, or a malformed id", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValue(token);
    vi.mocked(api.getMe).mockResolvedValue({ user, organizations: [mine], invitations: [] });
    await expect(chooseOrganizationAction(form({ organization: newId("org") }))).rejects.toThrow("REDIRECT /");
    await expect(chooseOrganizationAction(form({ organization: "org_x" }))).rejects.toThrow("REDIRECT /");
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });
});

describe("signOutAction", () => {
  it("revokes the session at the API, clears both cookies and goes to sign-in", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.signOutSession).mockResolvedValueOnce();
    await expect(signOutAction()).rejects.toThrow("REDIRECT /sign-in");
    expect(api.signOutSession).toHaveBeenCalledWith(token);
    expect(session.clearSession).toHaveBeenCalledTimes(1);
  });

  it("clears the cookies even when the API does not answer", async () => {
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(token);
    vi.mocked(api.signOutSession).mockRejectedValueOnce(new api.ApiError("unreachable", 0));
    await expect(signOutAction()).rejects.toThrow("REDIRECT /sign-in");
    expect(session.clearSession).toHaveBeenCalledTimes(1);
  });
});

// Slice 24c1: members and invitations. Each action does one thing and goes back with a notice; the API decides.
describe("member actions", () => {
  const member = newId("usr");
  const invitation = newId("inv");
  const key = "member-credential";
  const redirectTo = (url: string) => new RegExp(`^REDIRECT ${url.replace("?", "\\?")}$`);

  beforeEach(() => {
    vi.mocked(session.readSession).mockResolvedValue(key);
    vi.mocked(session.readSessionToken).mockResolvedValue(token);
  });

  it("invites an address, lower-cased, and says so", async () => {
    vi.mocked(api.createInvitation).mockResolvedValueOnce({} as never);
    await expect(inviteMemberAction(form({ email: " Guest@Example.com ", role: "viewer" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=invited"),
    );
    expect(api.createInvitation).toHaveBeenCalledWith(key, {
      email: "guest@example.com",
      role: "viewer",
      grants: [],
    });
  });

  it("invites a Member with the Apps chosen on the form, and ignores grants for other roles (slice 26d)", async () => {
    vi.mocked(api.createInvitation).mockResolvedValue({} as never);
    const shop = "app_0123456789abcdef01234567";
    const blog = "app_abcdef0123456789abcdef01";
    await expect(
      inviteMemberAction(
        form({ email: "cy@example.com", role: "member", [`grant_${shop}`]: "viewer", [`grant_${blog}`]: "none" }),
      ),
    ).rejects.toThrow(redirectTo("/settings/members?notice=invited"));
    expect(api.createInvitation).toHaveBeenLastCalledWith(key, {
      email: "cy@example.com",
      role: "member",
      grants: [{ app_id: shop, role: "viewer" }],
    });
    await expect(
      inviteMemberAction(form({ email: "ab@example.com", role: "admin", [`grant_${shop}`]: "admin" })),
    ).rejects.toThrow(redirectTo("/settings/members?notice=invited"));
    expect(api.createInvitation).toHaveBeenLastCalledWith(key, { email: "ab@example.com", role: "admin", grants: [] });
    await expect(
      inviteMemberAction(form({ email: "cy@example.com", role: "member", grant_nope: "viewer" })),
    ).rejects.toThrow(redirectTo("/settings/members?notice=invalid"));
  });

  it("refuses the role owner and a malformed address without asking the API", async () => {
    await expect(inviteMemberAction(form({ email: "guest@example.com", role: "owner" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=invalid"),
    );
    await expect(inviteMemberAction(form({ email: "nope", role: "viewer" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=invalid"),
    );
    expect(api.createInvitation).not.toHaveBeenCalled();
  });

  it("words each refusal of the API in its own notice", async () => {
    const cases: [unknown, string][] = [
      [new api.ConflictError("x", "already-member"), "already-member"],
      [new api.ConflictError("x", "invitation-limit"), "limit"],
      [new api.ApiError("x", 403), "forbidden"],
    ];
    for (const [error, notice] of cases) {
      vi.mocked(api.createInvitation).mockRejectedValueOnce(error);
      await expect(inviteMemberAction(form({ email: "guest@example.com", role: "admin" }))).rejects.toThrow(
        redirectTo(`/settings/members?notice=${notice}`),
      );
    }
    vi.mocked(api.removeMember).mockRejectedValueOnce(new api.ConflictError("x", "last-owner"));
    await expect(removeMemberAction(form({ member }))).rejects.toThrow(
      redirectTo("/settings/members?notice=last-owner"),
    );
  });

  it("resets a member's passkeys, and says so, or says why not (slice 24k)", async () => {
    await expect(resetMemberPasskeysAction(form({ member }))).rejects.toThrow(
      redirectTo("/settings/members?notice=passkeys-reset"),
    );
    expect(api.resetMemberPasskeys).toHaveBeenCalledWith(key, member);
    vi.mocked(api.resetMemberPasskeys).mockRejectedValueOnce(new api.ApiError("x", 403));
    await expect(resetMemberPasskeysAction(form({ member }))).rejects.toThrow(
      redirectTo("/settings/members?notice=forbidden"),
    );
    await expect(resetMemberPasskeysAction(form({ member: "nope" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=invalid"),
    );
  });

  it("changes a role, removes a member and revokes an invitation", async () => {
    await expect(changeMemberRoleAction(form({ member, role: "admin" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=role"),
    );
    expect(api.changeMemberRole).toHaveBeenCalledWith(key, member, "admin");
    await expect(removeMemberAction(form({ member }))).rejects.toThrow(redirectTo("/settings/members?notice=removed"));
    await expect(revokeInvitationAction(form({ invitation }))).rejects.toThrow(
      redirectTo("/settings/members?notice=revoked"),
    );
    expect(api.revokeInvitation).toHaveBeenCalledWith(key, invitation);
  });

  it("sends a malformed id back with a notice, without asking the API", async () => {
    await expect(changeMemberRoleAction(form({ member: "usr_x", role: "admin" }))).rejects.toThrow(
      redirectTo("/settings/members?notice=invalid"),
    );
    expect(api.changeMemberRole).not.toHaveBeenCalled();
  });

  it("accepting opens the Organization that invited; declining goes back home", async () => {
    vi.mocked(api.acceptInvitation).mockResolvedValueOnce({
      organization: { id: organization.id, name: "Acme", role: "viewer" },
    });
    await expect(answerInvitationAction(form({ invitation, answer: "accept" }))).rejects.toThrow(/REDIRECT \/apps/);
    expect(session.writeChosenOrganization).toHaveBeenCalledWith(organization.id);
    await expect(answerInvitationAction(form({ invitation, answer: "decline" }))).rejects.toThrow(/REDIRECT \/$/);
    expect(api.declineInvitation).toHaveBeenCalledWith(token, invitation);
  });
});

// Slice 24c2: the API keys page. The key lives in the action's state only; the API decides who may.
describe("API key actions", () => {
  const keyId = newId("key");
  const credential = "member-credential";
  const redirectTo = (url: string) => new RegExp(`^REDIRECT ${url.replace("?", "\\?")}$`);

  beforeEach(() => {
    vi.mocked(session.readSession).mockResolvedValue(credential);
  });

  it("makes a key and returns it once, with the expiry asked for", async () => {
    const made = generateKey("admin");
    vi.mocked(api.createAdminKey).mockResolvedValueOnce({ admin_key: { name: "CI", key: made.key } } as never);
    const state = await makeKeyAction(null, form({ name: "CI", expiry: "90" }));
    expect(state).toEqual({ ok: true, name: "CI", adminKey: made.key });
    expect(api.createAdminKey).toHaveBeenCalledWith(credential, { name: "CI", expires_in_days: 90 });
  });

  it("makes a key for one App (slice 26g), and refuses an App id that is not one without asking the API", async () => {
    const made = generateKey("admin");
    vi.mocked(api.createAdminKey).mockResolvedValueOnce({ admin_key: { name: "CI", key: made.key } } as never);
    await makeKeyAction(null, form({ name: "CI", expiry: "", app: "app_0123456789abcdef01234567" }));
    expect(api.createAdminKey).toHaveBeenCalledWith(credential, { name: "CI", app_id: "app_0123456789abcdef01234567" });
    vi.mocked(api.createAdminKey).mockClear();
    expect(await makeKeyAction(null, form({ name: "CI", expiry: "", app: "nope" }))).toMatchObject({ ok: false });
    expect(api.createAdminKey).not.toHaveBeenCalled();
  });

  it("sends no expiry for 'Never', and refuses an empty name, a long name and an unknown expiry without asking the API", async () => {
    vi.mocked(api.createAdminKey).mockResolvedValueOnce({ admin_key: { name: "CI", key: "k" } } as never);
    await makeKeyAction(null, form({ name: "CI", expiry: "" }));
    expect(api.createAdminKey).toHaveBeenCalledWith(credential, { name: "CI" });
    vi.mocked(api.createAdminKey).mockClear();
    for (const fields of [
      { name: "", expiry: "" },
      { name: "x".repeat(65), expiry: "" },
      { name: "CI", expiry: "7" },
    ]) {
      expect(await makeKeyAction(null, form(fields))).toMatchObject({ ok: false });
    }
    expect(api.createAdminKey).not.toHaveBeenCalled();
  });

  it("words the API's refusals and keeps what was typed", async () => {
    vi.mocked(api.createAdminKey).mockRejectedValueOnce(new api.ConflictError("x", "key-limit"));
    expect(await makeKeyAction(null, form({ name: "CI", expiry: "30" }))).toEqual({
      ok: false,
      message: "This Organization has as many active admin keys as it can hold. Revoke one first.",
      values: { name: "CI", days: "30", app: "" },
    });
    vi.mocked(api.createAdminKey).mockRejectedValueOnce(new api.ApiError("x", 403));
    expect(await makeKeyAction(null, form({ name: "CI", expiry: "" }))).toMatchObject({
      ok: false,
      message: "Only an Owner can make a key.",
    });
  });

  it("revokes a key, treats a key already gone as revoked, and words a refusal", async () => {
    await expect(revokeKeyAction(form({ key: keyId }))).rejects.toThrow(redirectTo("/settings/keys?notice=revoked"));
    expect(api.revokeAdminKey).toHaveBeenCalledWith(credential, keyId);
    vi.mocked(api.revokeAdminKey).mockRejectedValueOnce(new api.NotFoundError("x"));
    await expect(revokeKeyAction(form({ key: keyId }))).rejects.toThrow(redirectTo("/settings/keys?notice=revoked"));
    vi.mocked(api.revokeAdminKey).mockRejectedValueOnce(new api.ApiError("x", 403));
    await expect(revokeKeyAction(form({ key: keyId }))).rejects.toThrow(redirectTo("/settings/keys?notice=forbidden"));
    await expect(revokeKeyAction(form({ key: "nope" }))).rejects.toThrow(redirectTo("/settings/keys?notice=failed"));
  });
});

// Slice 24b: passkeys and step-up. The browser does the ceremony; these carry the challenge out and the answer back.
describe("passkey and step-up actions", () => {
  const credential = "member-credential";
  const redirectTo = (url: string) => new RegExp(`^REDIRECT ${url.replace(/[?]/g, "\\?")}$`);
  const assertion = { id: "AAAA", clientDataJSON: "BBBB", authenticatorData: "CCCC", signature: "DDDD" };

  beforeEach(() => {
    vi.mocked(session.readSession).mockResolvedValue(credential);
    vi.mocked(session.readSessionToken).mockResolvedValue(token);
  });

  it("sends a refused sensitive act to the step-up page, which comes back to the page it left", async () => {
    vi.mocked(api.createInvitation).mockRejectedValueOnce(new api.StepUpRequiredError("x"));
    await expect(inviteMemberAction(form({ email: "guest@example.com", role: "viewer" }))).rejects.toThrow(
      redirectTo("/step-up?next=%2Fsettings%2Fmembers"),
    );
    vi.mocked(api.createAdminKey).mockRejectedValueOnce(new api.StepUpRequiredError("x"));
    await expect(makeKeyAction(null, form({ name: "CI", expiry: "" }))).rejects.toThrow(
      redirectTo("/step-up?next=%2Fsettings%2Fkeys"),
    );
    vi.mocked(api.revokeAdminKey).mockRejectedValueOnce(new api.StepUpRequiredError("x"));
    await expect(revokeKeyAction(form({ key: newId("key") }))).rejects.toThrow(
      redirectTo("/step-up?next=%2Fsettings%2Fkeys"),
    );
  });

  it("sends adding or removing a passkey to the step-up page too, back to Security", async () => {
    vi.mocked(api.passkeyRegistrationOptions).mockRejectedValueOnce(new api.StepUpRequiredError("x"));
    await expect(startPasskeyRegistrationAction()).rejects.toThrow(redirectTo("/step-up?next=%2Fsettings%2Fsecurity"));
    vi.mocked(api.deletePasskey).mockRejectedValueOnce(new api.StepUpRequiredError("x"));
    await expect(removePasskeyAction(form({ passkey: newId("pk") }))).rejects.toThrow(
      redirectTo("/step-up?next=%2Fsettings%2Fsecurity"),
    );
  });

  it("carries the registration options out and the credential back, with the session token alone", async () => {
    const options = {
      challenge: "AAAA",
      rp: { id: "x", name: "x" },
      user: { id: "A", name: "n", display_name: "n" },
      exclude_credentials: [],
    };
    vi.mocked(api.passkeyRegistrationOptions).mockResolvedValueOnce(options);
    expect(await startPasskeyRegistrationAction()).toEqual({ ok: true, options });
    expect(api.passkeyRegistrationOptions).toHaveBeenCalledWith(token);
    vi.mocked(api.registerPasskey).mockResolvedValueOnce({} as never);
    expect(
      await finishPasskeyRegistrationAction({
        name: " Laptop ",
        id: "AAAA",
        clientDataJSON: "B",
        attestationObject: "C",
      }),
    ).toEqual({ ok: true });
    expect(api.registerPasskey).toHaveBeenCalledWith(token, {
      name: "Laptop",
      id: "AAAA",
      client_data_json: "B",
      attestation_object: "C",
    });
  });

  it("words the refusals of a registration, and refuses an empty name without asking the API", async () => {
    vi.mocked(api.registerPasskey).mockClear();
    expect(
      await finishPasskeyRegistrationAction({ name: "  ", id: "A", clientDataJSON: "B", attestationObject: "C" }),
    ).toMatchObject({ ok: false });
    expect(api.registerPasskey).not.toHaveBeenCalled();
    const cases: [unknown, RegExp][] = [
      [new api.ConflictError("x", "passkey-limit"), /most passkeys/],
      [new api.ConflictError("x", "passkey-exists"), /already has a passkey/],
      [new api.ValidationError("x", []), /not accepted/],
      [new api.ApiError("x", 503), /no passkey settings/],
    ];
    for (const [error, message] of cases) {
      vi.mocked(api.registerPasskey).mockRejectedValueOnce(error);
      const done = await finishPasskeyRegistrationAction({
        name: "L",
        id: "A",
        clientDataJSON: "B",
        attestationObject: "C",
      });
      expect(done).toMatchObject({ ok: false });
      expect((done as { message: string }).message).toMatch(message);
    }
  });

  it("removes a passkey, treats one already gone as removed, and refuses a malformed id", async () => {
    const id = newId("pk");
    await expect(removePasskeyAction(form({ passkey: id }))).rejects.toThrow(
      redirectTo("/settings/security?notice=removed"),
    );
    expect(api.deletePasskey).toHaveBeenCalledWith(token, id);
    vi.mocked(api.deletePasskey).mockRejectedValueOnce(new api.NotFoundError("x"));
    await expect(removePasskeyAction(form({ passkey: id }))).rejects.toThrow(
      redirectTo("/settings/security?notice=removed"),
    );
    await expect(removePasskeyAction(form({ passkey: "nope" }))).rejects.toThrow(
      redirectTo("/settings/security?notice=failed"),
    );
  });

  it("steps up with a passkey and goes back only to a path of this Console", async () => {
    const options = { challenge: "AAAA", rp_id: "x", allow_credentials: ["AAAA"] };
    vi.mocked(api.stepUpOptions).mockResolvedValueOnce(options);
    expect(await startStepUpAction()).toEqual({ ok: true, options });
    vi.mocked(api.stepUpWithPasskey).mockResolvedValue(undefined);
    expect(await finishStepUpAction({ ...assertion, next: "/settings/keys" })).toEqual({
      ok: true,
      next: "/settings/keys",
    });
    expect(api.stepUpWithPasskey).toHaveBeenCalledWith(token, {
      id: "AAAA",
      client_data_json: "BBBB",
      authenticator_data: "CCCC",
      signature: "DDDD",
    });
    for (const next of ["https://evil.example.com/", "//evil.example.com", "/\\evil", "javascript:alert(1)", ""]) {
      expect(await finishStepUpAction({ ...assertion, next })).toEqual({ ok: true, next: "/" });
    }
  });

  it("words a refused assertion, and a wrong email code, without leaving the page", async () => {
    vi.mocked(api.stepUpWithPasskey).mockRejectedValueOnce(new api.ValidationError("x", []));
    expect(await finishStepUpAction({ ...assertion, next: "/" })).toMatchObject({ ok: false, message: /not accepted/ });
    vi.mocked(api.stepUpWithCode).mockRejectedValueOnce(new api.UnauthorizedError("x"));
    expect(await finishStepUpCodeAction({ code: "123456", next: "/" })).toMatchObject({
      ok: false,
      message: /wrong or no longer valid/,
    });
    vi.mocked(api.stepUpWithCode).mockClear();
    expect(await finishStepUpCodeAction({ code: "12a", next: "/" })).toMatchObject({ ok: false });
    expect(api.stepUpWithCode).not.toHaveBeenCalled();
    vi.mocked(api.stepUpWithCode).mockResolvedValueOnce(undefined);
    expect(await finishStepUpCodeAction({ code: " 123456 ", next: "/settings/members" })).toEqual({
      ok: true,
      next: "/settings/members",
    });
    expect(api.stepUpWithCode).toHaveBeenCalledWith(token, "123456");
  });

  it("mails a step-up code, and says when the server cannot", async () => {
    vi.mocked(visitor.visitorAddress).mockResolvedValueOnce("203.0.113.5");
    expect(await startStepUpCodeAction()).toEqual({ ok: true });
    // Slice 61: the API counts these codes by network too: the visitor's, not the Console's.
    expect(api.startStepUpCode).toHaveBeenCalledWith(token, "203.0.113.5");
    vi.mocked(api.startStepUpCode).mockRejectedValueOnce(new api.ApiError("x", 503));
    expect(await startStepUpCodeAction()).toMatchObject({ ok: false, message: /cannot send codes/ });
  });
});
