// @vitest-environment node
import { generateKey, newId } from "@antireverse/protocol/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The actions are exercised through their interface with the API client and the session replaced by fakes.
vi.mock("@/lib/api.ts", async (original) => ({
  ...(await original<typeof import("@/lib/api.ts")>()),
  createMyOrganization: vi.fn(),
  createApp: vi.fn(),
}));
vi.mock("@/lib/session.ts", () => ({
  readSession: vi.fn(),
  readSessionToken: vi.fn(),
  writeChosenOrganization: vi.fn(),
}));
// redirect() never returns: the real one throws a control-flow signal, and so does this one.
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT ${url}`);
  }),
}));

import { redirect } from "next/navigation";
import { createAppAction, createOrganizationAction } from "@/app/actions.ts";
import * as api from "@/lib/api.ts";
import * as session from "@/lib/session.ts";

const token = `ars_${"a".repeat(43)}`;
const shield = generateKey("shield", "production");
const organization = { id: newId("org"), name: "Acme", created_at: "2026-11-10T08:00:00.000Z" };
// The member credential: the session token with the chosen Organization (slice 24a).
const credential = `${token}:${organization.id}`;
const app = { id: newId("app"), name: "shop-web", created_at: "2026-11-10T08:01:00.000Z" };

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) data.set(name, value);
  return data;
}

beforeEach(() => {
  vi.mocked(api.createMyOrganization).mockReset();
  vi.mocked(api.createApp).mockReset();
  vi.mocked(session.readSession).mockReset();
  vi.mocked(session.readSessionToken).mockReset().mockResolvedValue(token);
  vi.mocked(session.writeChosenOrganization).mockReset();
  vi.mocked(redirect).mockClear();
});

// The happy path and the session cases are in accounts-actions.test.ts (slice 24a).
describe("createOrganizationAction", () => {
  it("refuses an empty name without calling the API and stores nothing", async () => {
    const state = await createOrganizationAction(null, form({ name: "   " }));
    expect(state).toEqual({ ok: false, errors: [{ path: "name", message: "Enter a name." }], values: { name: "" } });
    expect(api.createMyOrganization).not.toHaveBeenCalled();
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });

  it("refuses a missing name field", async () => {
    const state = await createOrganizationAction(null, new FormData());
    expect(state).toMatchObject({ ok: false, errors: [{ path: "name", message: "Enter a name." }] });
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });

  it("refuses a name of 81 characters and gives the typed value back", async () => {
    const name = "a".repeat(81);
    const state = await createOrganizationAction(null, form({ name }));
    expect(state).toEqual({
      ok: false,
      errors: [{ path: "name", message: "Use 80 characters or fewer." }],
      values: { name },
    });
    expect(api.createMyOrganization).not.toHaveBeenCalled();
  });

  it("reports a refusal by the API next to the field and stores nothing", async () => {
    vi.mocked(api.createMyOrganization).mockRejectedValueOnce(
      new api.ValidationError("refused", [{ path: "name", message: "Too big" }]),
    );
    const state = await createOrganizationAction(null, form({ name: "Acme" }));
    expect(state).toEqual({
      ok: false,
      errors: [{ path: "name", message: "The API did not accept this value. Change it and try again." }],
      values: { name: "Acme" },
    });
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });

  it("says what failed and what to do when the API does not answer", async () => {
    vi.mocked(api.createMyOrganization).mockRejectedValueOnce(new api.ApiError("unreachable", 0));
    const state = await createOrganizationAction(null, form({ name: "Acme" }));
    expect(state).toEqual({
      ok: false,
      errors: [
        {
          path: "",
          message: "The Airverse API did not answer, so nothing was saved. Check that it is running, then try again.",
        },
      ],
      values: { name: "Acme" },
    });
    expect(session.writeChosenOrganization).not.toHaveBeenCalled();
  });
});

describe("createAppAction", () => {
  it("creates the App with the session's credential and returns the Shield key once", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(credential);
    vi.mocked(api.createApp).mockResolvedValueOnce({ app, shield_key: { ...shield, environment: "production" } });
    const state = await createAppAction(null, form({ name: " shop-web ", environment: "production" }));
    expect(api.createApp).toHaveBeenCalledWith(credential, { name: "shop-web", environment: "production" });
    expect(state).toEqual({ ok: true, app, shieldKey: shield.key, environment: "production" });
    expect(redirect).not.toHaveBeenCalled();
    expect(JSON.stringify(state)).not.toContain(token);
  });

  it("defaults the Environment to development", async () => {
    const dev = generateKey("shield", "development");
    vi.mocked(session.readSession).mockResolvedValueOnce(credential);
    vi.mocked(api.createApp).mockResolvedValueOnce({ app, shield_key: { ...dev, environment: "development" } });
    const state = await createAppAction(null, form({ name: "shop-web" }));
    expect(api.createApp).toHaveBeenCalledWith(credential, { name: "shop-web", environment: "development" });
    expect(state).toMatchObject({ ok: true, environment: "development" });
  });

  it("requires a session: without one it goes to / and never calls the API", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(undefined);
    await expect(createAppAction(null, form({ name: "shop-web" }))).rejects.toThrow("REDIRECT /");
    expect(redirect).toHaveBeenCalledWith("/");
    expect(api.createApp).not.toHaveBeenCalled();
  });

  it("goes to sign-in when the API no longer accepts the session", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(credential);
    vi.mocked(api.createApp).mockRejectedValueOnce(new api.UnauthorizedError("no"));
    await expect(createAppAction(null, form({ name: "shop-web" }))).rejects.toThrow("REDIRECT /sign-in");
  });

  it("refuses an empty name and an unknown Environment without calling the API", async () => {
    vi.mocked(session.readSession).mockResolvedValue(credential);
    expect(await createAppAction(null, form({ name: "", environment: "production" }))).toEqual({
      ok: false,
      errors: [{ path: "name", message: "Enter a name." }],
      values: { name: "", environment: "production" },
    });
    expect(await createAppAction(null, form({ name: "shop-web", environment: "moon" }))).toEqual({
      ok: false,
      errors: [{ path: "environment", message: "Choose Production, Staging or Development." }],
      values: { name: "shop-web", environment: "moon" },
    });
    expect(api.createApp).not.toHaveBeenCalled();
  });

  it("says what failed and what to do when the API does not answer", async () => {
    vi.mocked(session.readSession).mockResolvedValueOnce(credential);
    vi.mocked(api.createApp).mockRejectedValueOnce(new api.ApiError("unreachable", 0));
    const state = await createAppAction(null, form({ name: "shop-web", environment: "staging" }));
    expect(state).toMatchObject({
      ok: false,
      errors: [{ path: "" }],
      values: { name: "shop-web", environment: "staging" },
    });
  });
});
