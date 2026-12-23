import { describe, expect, it } from "vitest";
import {
  AUDIT_ACTIONS,
  AUTH_LIMITS,
  AuditEntrySchema,
  ClaimOrganizationRequestSchema,
  CONFLICT_REASONS,
  CreateApiKeyRequestSchema,
  CreateMyOrganizationRequestSchema,
  EMAIL_CODE_PATTERN,
  EmailStartRequestSchema,
  EmailVerifyRequestSchema,
  EXAMPLE_AUDIT_ENTRY,
  ID_PATTERNS,
  MEMBER_ROLES,
  MembersResponseSchema,
  MeResponseSchema,
  ORGANIZATION_HEADER,
  RegisterPasskeyRequestSchema,
  SAFE_MODE_HOLDERS,
  SESSION_TOKEN_PATTERN,
  SessionResponseSchema,
  SignInEmailSchema,
  SwitchActorSchema,
} from "../src/index.ts";
import { auditHash, generateEmailCode, generateSessionToken, hashKey, newId } from "../src/server.ts";
import { SAFE_NAMES, UNSAFE_NAMES } from "./names.ts";

// Slice 24a: user accounts. The isomorphic schemas of sign-in, sessions and `/v1/me`, the session token and the
// one-time code, and the actor `user` of the audit log and the switches.

describe("the names that a person gives (slice 43)", () => {
  it("follow one rule, for an Organization, a key and a passkey: the database holds no NUL and no half of a pair", () => {
    const passkey = { id: "aa", client_data_json: "aa", attestation_object: "aa" };
    for (const read of [
      (name: string) => CreateMyOrganizationRequestSchema.safeParse({ name }),
      (name: string) => CreateApiKeyRequestSchema.safeParse({ name }),
      (name: string) => RegisterPasskeyRequestSchema.safeParse({ ...passkey, name }),
    ]) {
      for (const name of UNSAFE_NAMES)
        expect(read(name).error?.issues[0]?.path, JSON.stringify(name)).toEqual(["name"]);
      for (const name of SAFE_NAMES) expect(read(name).success, name).toBe(true);
    }
  });
});

describe("identifiers and secrets of user accounts", () => {
  it("has the user and session id prefixes", () => {
    expect(newId("usr")).toMatch(ID_PATTERNS.usr);
    expect(newId("ses")).toMatch(ID_PATTERNS.ses);
    expect(ID_PATTERNS.usr.test(newId("key"))).toBe(false);
  });

  it("makes a session token of `ars_` and 32 random bytes, never the same twice", () => {
    const tokens = new Set(Array.from({ length: 200 }, () => generateSessionToken()));
    expect(tokens.size).toBe(200);
    for (const token of tokens) expect(token).toMatch(SESSION_TOKEN_PATTERN);
    expect(SESSION_TOKEN_PATTERN.test(`aro_${"a".repeat(43)}`)).toBe(false);
    expect(SESSION_TOKEN_PATTERN.test(`ars_${"a".repeat(42)}`)).toBe(false);
    // Stored as its SHA-256, like a key.
    expect(hashKey(generateSessionToken())).toMatch(/^[0-9a-f]{64}$/);
  });

  it("makes a six-digit code, uniformly: every digit appears in every place", () => {
    const codes = Array.from({ length: 2_000 }, () => generateEmailCode());
    for (const code of codes) expect(code).toMatch(EMAIL_CODE_PATTERN);
    for (let place = 0; place < 6; place++) {
      expect(new Set(codes.map((code) => code[place])).size).toBe(10);
    }
  });

  it("states its limits", () => {
    expect(AUTH_LIMITS).toMatchObject({
      codeTtlSeconds: 600,
      codeAttempts: 5,
      codesPerAddressPerHour: 5,
      sessionIdleSeconds: 12 * 3_600,
      sessionAbsoluteSeconds: 7 * 86_400,
      invitationTtlSeconds: 7 * 86_400,
      invitationsPerOrganization: 50,
    });
    expect(ORGANIZATION_HEADER).toBe("X-Airverse-Organization");
    expect(MEMBER_ROLES).toEqual(["owner", "admin", "viewer", "member"]);
  });
});

describe("email addresses", () => {
  it("trims and lowercases an address", () => {
    expect(SignInEmailSchema.parse("  Ana.Smith@Example.COM ")).toBe("ana.smith@example.com");
  });

  it.each([
    "",
    "no-at-sign",
    "@example.com",
    "ana@",
    "ana@localhost",
    "ana smith@example.com",
    "ana@exa mple.com",
    "ana@@example.com",
    "ana@example.com\nBcc: other@example.com",
    "ana\u0000@example.com",
    `${"a".repeat(250)}@example.com`,
  ])("refuses %j", (address) => {
    expect(SignInEmailSchema.safeParse(address).success).toBe(false);
  });

  it("refuses unknown members in the sign-in bodies", () => {
    expect(EmailStartRequestSchema.safeParse({ email: "ana@example.com" }).success).toBe(true);
    expect(EmailStartRequestSchema.safeParse({ email: "ana@example.com", admin: true }).success).toBe(false);
    expect(EmailVerifyRequestSchema.safeParse({ email: "ana@example.com", code: "012345" }).success).toBe(true);
    expect(EmailVerifyRequestSchema.safeParse({ email: "ana@example.com", code: "12345" }).success).toBe(false);
    expect(EmailVerifyRequestSchema.safeParse({ email: "ana@example.com", code: "abcdef" }).success).toBe(false);
  });
});

describe("account responses", () => {
  const user = { id: newId("usr"), email: "ana@example.com" };

  it("describes a session without saying anything about the token but itself", () => {
    const token = generateSessionToken();
    expect(SessionResponseSchema.parse({ session: { token, expires_at: "2026-12-17T00:00:00.000Z" }, user })).toEqual({
      session: { token, expires_at: "2026-12-17T00:00:00.000Z" },
      user,
    });
    expect(SessionResponseSchema.safeParse({ session: { token: "aro_x", expires_at: "x" }, user }).success).toBe(false);
  });

  it("lists a user's Organizations with the role", () => {
    const me = {
      user: { ...user, created_at: "2026-12-10T00:00:00.000Z" },
      organizations: [{ id: newId("org"), name: "Acme", role: "owner" }],
      invitations: [
        {
          id: newId("inv"),
          organization: { id: newId("org"), name: "Beta" },
          role: "viewer",
          created_at: "2026-12-18T00:00:00.000Z",
          expires_at: "2026-12-25T00:00:00.000Z",
        },
      ],
    };
    expect(MeResponseSchema.parse(me)).toEqual(me);
    expect(
      MeResponseSchema.safeParse({ ...me, organizations: [{ ...me.organizations[0], role: "superuser" }] }).success,
    ).toBe(false);
  });

  it("lists an Organization's members", () => {
    const members = {
      members: [{ user_id: user.id, email: user.email, role: "owner", created_at: "2026-12-10T00:00:00.000Z" }],
    };
    expect(MembersResponseSchema.parse(members)).toEqual(members);
  });

  it("takes a name to create an Organization and an admin key to claim one", () => {
    expect(CreateMyOrganizationRequestSchema.parse({ name: "  Acme  " })).toEqual({ name: "Acme" });
    const adminKey = `aro_${"A".repeat(43)}`;
    expect(ClaimOrganizationRequestSchema.parse({ admin_key: adminKey })).toEqual({ admin_key: adminKey });
    expect(ClaimOrganizationRequestSchema.safeParse({ admin_key: `ark_prod_${"A".repeat(43)}` }).success).toBe(false);
  });
});

describe("the actor `user`", () => {
  const userId = newId("usr");
  const entry = { ...EXAMPLE_AUDIT_ENTRY, actor: { kind: "user" as const, user_id: userId } };

  it("is an audit actor named by its user id, and the entry hashes", () => {
    expect(AuditEntrySchema.parse(entry).actor).toEqual({ kind: "user", user_id: userId });
    const { hash: _hash, ...unhashed } = entry;
    expect(auditHash(unhashed)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("names exactly one of key and user", () => {
    for (const actor of [
      { kind: "user" },
      { kind: "user", key_id: newId("key") },
      { kind: "user", user_id: userId, key_id: newId("key") },
      { kind: "admin_key", key_id: newId("key"), user_id: userId },
      { kind: "admin_key", user_id: userId },
      { kind: "system", user_id: userId },
      { kind: "user", user_id: newId("key") },
    ]) {
      expect(AuditEntrySchema.safeParse({ ...entry, actor }).success, JSON.stringify(actor)).toBe(false);
    }
  });

  it("throws and holds a switch", () => {
    expect(SwitchActorSchema.parse({ kind: "user", user_id: userId })).toEqual({ kind: "user", user_id: userId });
    expect(SwitchActorSchema.safeParse({ kind: "user", user_id: newId("key") }).success).toBe(false);
    expect(SAFE_MODE_HOLDERS).toEqual(["admin_key", "user", "operator"]);
  });

  it("has the claim action and the claimed conflict", () => {
    expect(AUDIT_ACTIONS).toContain("organization.claim");
    expect(CONFLICT_REASONS).toContain("organization-claimed");
  });
});
