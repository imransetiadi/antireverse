// @vitest-environment node
import { generateKey, generateSessionToken, newId } from "@antireverse/protocol/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const store = vi.hoisted(() => ({ get: vi.fn(), set: vi.fn(), delete: vi.fn() }));
vi.mock("next/headers", () => ({ cookies: async () => store }));

import {
  clearSession,
  credentialIn,
  memberCredential,
  ORGANIZATION_COOKIE,
  parseMemberCredential,
  readChosenOrganization,
  readSession,
  readSessionToken,
  SESSION_COOKIE,
  writeChosenOrganization,
  writeSession,
} from "@/lib/session.ts";

const token = generateSessionToken();
const organizationId = newId("org");

/** A cookie store holding these values. */
function holding(values: Record<string, string>): void {
  store.get.mockImplementation((name: string) =>
    values[name] === undefined ? undefined : { name, value: values[name] },
  );
}

beforeEach(() => {
  store.get.mockReset();
  store.set.mockReset();
  store.delete.mockReset();
});
afterEach(() => vi.unstubAllEnvs());

describe("session (slice 24a)", () => {
  it("names the cookies ar_session and ar_org", () => {
    expect(SESSION_COOKIE).toBe("ar_session");
    expect(ORGANIZATION_COOKIE).toBe("ar_org");
  });

  it("writes the session token with exactly the options of contract C6, and forgets the Organization chosen before", async () => {
    vi.stubEnv("NODE_ENV", "development");
    await writeSession(token);
    expect(store.set).toHaveBeenCalledTimes(1);
    expect(store.set).toHaveBeenCalledWith("ar_session", token, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: false,
      maxAge: 604_800,
    });
    expect(store.delete).toHaveBeenCalledWith("ar_org");
  });

  it("writes the chosen Organization with the same options, secure only in production", async () => {
    vi.stubEnv("NODE_ENV", "production");
    await writeChosenOrganization(organizationId);
    expect(store.set).toHaveBeenCalledWith("ar_org", organizationId, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: true,
      maxAge: 604_800,
    });
  });

  it("reads the member credential only when both cookies hold well-formed values", async () => {
    holding({ ar_session: token, ar_org: organizationId });
    expect(await readSession()).toBe(memberCredential(token, organizationId));
    expect(await readSessionToken()).toBe(token);
    expect(await readChosenOrganization()).toBe(organizationId);

    holding({ ar_session: token });
    expect(await readSession()).toBeUndefined();
    expect(await readSessionToken()).toBe(token);

    holding({ ar_org: organizationId });
    expect(await readSession()).toBeUndefined();
    expect(await readSessionToken()).toBeUndefined();
  });

  it("treats an empty or malformed cookie as none — an admin key is no session", async () => {
    holding({ ar_session: "", ar_org: organizationId });
    expect(await readSession()).toBeUndefined();
    holding({ ar_session: generateKey("admin").key, ar_org: organizationId });
    expect(await readSession()).toBeUndefined();
    expect(await readSessionToken()).toBeUndefined();
    holding({ ar_session: token, ar_org: "org_../../x" });
    expect(await readSession()).toBeUndefined();
    expect(await readChosenOrganization()).toBeUndefined();
  });

  it("reads the credential from a Route Handler's cookies the same way", () => {
    const jar = (values: Record<string, string>) => ({
      get: (name: string) => (values[name] === undefined ? undefined : { value: values[name] as string }),
    });
    expect(credentialIn(jar({ ar_session: token, ar_org: organizationId }))).toBe(`${token}:${organizationId}`);
    expect(credentialIn(jar({ ar_admin: generateKey("admin").key }))).toBeUndefined();
  });

  it("splits a member credential, and nothing else", () => {
    expect(parseMemberCredential(memberCredential(token, organizationId))).toEqual({ token, organizationId });
    expect(parseMemberCredential(token)).toBeNull();
    expect(parseMemberCredential(generateKey("admin").key)).toBeNull();
    expect(parseMemberCredential(`${token}:${organizationId}:x`)).toBeNull();
  });

  it("clears both cookies", async () => {
    await clearSession();
    expect(store.delete).toHaveBeenCalledWith("ar_session");
    expect(store.delete).toHaveBeenCalledWith("ar_org");
  });
});
