// @vitest-environment node
import { newId } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const requestHeaders = vi.hoisted(() => ({ current: new Headers() }));
vi.mock("next/headers", () => ({ headers: async () => requestHeaders.current }));
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  getOrganization: vi.fn(),
}));
vi.mock("@/lib/session.ts", () => ({ readSession: vi.fn(), readSessionToken: vi.fn() }));
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import * as api from "@/lib/api.ts";
import { isActionRequest, requireSession } from "@/lib/guard.ts";
import * as session from "@/lib/session.ts";

const organizationId = newId("org");
// The member credential: a session token with the chosen Organization (slice 24a).
const key = `ars_${"a".repeat(43)}:${organizationId}`;
const organization = { id: organizationId, name: "Acme", created_at: "2026-11-10T08:00:00.000Z" };

beforeEach(() => {
  requestHeaders.current = new Headers();
  vi.mocked(api.getOrganization).mockReset();
  vi.mocked(session.readSession).mockReset();
  vi.mocked(session.readSessionToken).mockReset();
});

describe("requireSession", () => {
  it("goes to sign-in without a session and does not call the API", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(undefined);
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(undefined);
    await expect(requireSession()).rejects.toThrow("REDIRECT /sign-in");
    expect(api.getOrganization).not.toHaveBeenCalled();
  });

  it("goes to / to choose an Organization when signed in with none chosen", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(undefined);
    vi.mocked(session.readSessionToken).mockResolvedValueOnce(`ars_${"a".repeat(43)}`);
    await expect(requireSession()).rejects.toThrow(/^REDIRECT \/$/);
    expect(api.getOrganization).not.toHaveBeenCalled();
  });

  it("goes back to choosing when the member no longer belongs to the chosen Organization", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(key);
    vi.mocked(api.getOrganization).mockRejectedValueOnce(new api.ApiError("forbidden", 403));
    await expect(requireSession()).rejects.toThrow("REDIRECT /?switch=1");
  });

  it("returns the key and the Organization it belongs to", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(key);
    vi.mocked(api.getOrganization).mockResolvedValueOnce({ organization });
    expect(await requireSession()).toEqual({ key, organization });
    expect(api.getOrganization).toHaveBeenCalledWith(key);
  });

  it("goes to sign-in, with no key in the address, when the API no longer accepts the session", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(key);
    vi.mocked(api.getOrganization).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    await expect(requireSession()).rejects.toThrow("REDIRECT /sign-in?reason=expired");
  });

  it("lets any other failure reach the error screen", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(key);
    const down = new api.ApiError("unreachable", 0);
    vi.mocked(api.getOrganization).mockRejectedValueOnce(down);
    await expect(requireSession()).rejects.toBe(down);
  });
});

describe("isActionRequest", () => {
  it("is false for a plain page request", async () => {
    requestHeaders.current = new Headers({ accept: "text/html" });
    expect(await isActionRequest()).toBe(false);
  });

  it("is true while a Server Action is being answered, with or without JavaScript", async () => {
    requestHeaders.current = new Headers({ "next-action": "40c1f5a0" });
    expect(await isActionRequest()).toBe(true);
    requestHeaders.current = new Headers({ "content-type": "multipart/form-data; boundary=----x" });
    expect(await isActionRequest()).toBe(true);
    requestHeaders.current = new Headers({ "content-type": "application/x-www-form-urlencoded" });
    expect(await isActionRequest()).toBe(true);
  });
});
