import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readPublicSignupSetting } from "../src/routes/organizations.ts";
import { bearer, expectProblem, json, makeTestApi, type TestApi } from "./helpers.ts";

// Slice 24c3: `POST /v1/organizations` needs no key and hands out an admin key, so it is closed unless the operator
// opens it (`AR_PUBLIC_ORGANIZATIONS=1`: scripts, the release gate, tests). People make Organizations signed in.

vi.setConfig({ testTimeout: 30_000, hookTimeout: 30_000 });

describe("public Organization signup (slice 24c3)", () => {
  let closed: TestApi;
  let open: TestApi;

  beforeAll(async () => {
    closed = await makeTestApi({ publicOrganizations: false });
    open = await makeTestApi({ publicOrganizations: true });
  });

  afterAll(async () => {
    await closed.close();
    await open.close();
  });

  it("answers 403 signup-closed, and makes nothing, while it is closed", async () => {
    const res = await closed.app.request("/v1/organizations", json({ name: "Acme" }));
    const body = await expectProblem(res, 403);
    expect(body.type).toBe("https://antireverse.dev/problems/signup-closed");
    expect(body.detail).toContain("signed-in person");
    const rows = await closed.db.tx("none", (q) =>
      q.query("SELECT id FROM organizations").then((result) => result.rows),
    );
    expect(rows).toEqual([]);
  });

  it("answers the closed signup the same for any body, before reading it", async () => {
    const invalid = await closed.app.request("/v1/organizations", json({ nope: true }));
    expect((await expectProblem(invalid, 403)).type).toMatch(/signup-closed$/);
  });

  it("still makes an Organization when the operator opened it", async () => {
    const res = await open.app.request("/v1/organizations", json({ name: "Acme" }));
    expect(res.status).toBe(201);
    const { admin_key } = (await res.json()) as { admin_key: { key: string } };
    open.issuedKeys.push(admin_key.key);
    expect((await open.app.request("/v1/organization", { headers: bearer(admin_key.key) })).status).toBe(200);
  });

  it("is closed by default", async () => {
    const byDefault = await makeTestApi({ publicOrganizations: undefined });
    try {
      expect((await byDefault.app.request("/v1/organizations", json({ name: "Acme" }))).status).toBe(403);
    } finally {
      await byDefault.close();
    }
  });

  it("reads AR_PUBLIC_ORGANIZATIONS: 1 opens it, unset, empty and 0 leave it closed, anything else stops the start", () => {
    expect(readPublicSignupSetting({})).toBe(false);
    expect(readPublicSignupSetting({ AR_PUBLIC_ORGANIZATIONS: "" })).toBe(false);
    expect(readPublicSignupSetting({ AR_PUBLIC_ORGANIZATIONS: "0" })).toBe(false);
    expect(readPublicSignupSetting({ AR_PUBLIC_ORGANIZATIONS: "1" })).toBe(true);
    expect(() => readPublicSignupSetting({ AR_PUBLIC_ORGANIZATIONS: "yes" })).toThrow(/AR_PUBLIC_ORGANIZATIONS/);
  });
});
