import { describe, expect, it } from "vitest";
import { bodyFacts } from "../src/campaign/body-facts.ts";

const HOST = "api.acme-shop.io";
const facts = (value: unknown) => bodyFacts(typeof value === "string" ? value : JSON.stringify(value), HOST);

describe("bodyFacts (slice 52)", () => {
  it("gives the shape of a record and no value of it", () => {
    const one = facts({ id: 7, total: 12.5, customer: { name: "Jane Roe", email: "jane@acme-shop.io" } });
    expect(one).toMatchObject({
      json: "object",
      keys: ["customer", "customer.email", "customer.name", "id", "total"],
      data: true,
      denies: false,
      people: 1,
      secrets: [],
    });
    expect(JSON.stringify(one)).not.toMatch(/Jane|jane|12\.5/);
    expect(facts({ id: 8, total: 1, customer: { name: "B", email: "b@x.io" } }).keys).toEqual(one.keys);
    expect(facts({ id: 7 }).digest).not.toBe(facts({ id: 8 }).digest);
  });

  it("names the fields that hold a secret, and leaves labels, masks and public keys alone", () => {
    const secrets = (value: unknown) => facts(value).secrets;
    expect(secrets({ users: [{ id: 1, password_hash: "$2b$10$abcdefghijkl", apiKey: "k3y-9f8a7b6c" }] })).toEqual([
      "apiKey",
      "password_hash",
    ]);
    expect(secrets({ id: 1, username: "root", password: "letmein" })).toEqual(["password"]);
    for (const value of [
      { password: "Password" },
      { login: { password: "Kennwort" }, title: "Anmelden" },
      { password: "********" },
      { password: "[redacted]" },
      { errors: { password: "is required" } },
      { password: "At least 8 characters" },
      { password: true },
      { password: null },
      { password: "" },
      { apiKey: "AIzaSyD-public-browser-key-1" },
      { api_key: "pk_live_1234567890" },
      { token: "csrf-1234567890" },
      { passwordPolicy: "min8-upper1" },
      // Translations (independent review): the labels beside it are labels too.
      { login: { email: "E-Mail", username: "Benutzername", password: "Passwort" } },
      { email: "E-mail", password: "Wachtwoord:" },
    ]) {
      expect(secrets(value), JSON.stringify(value)).toEqual([]);
    }
  });

  it("counts the people whose address is in it, and not the offices", () => {
    expect(facts([{ email: "a@x.io" }, { email: "A@x.io" }, { contactEmail: "b@y.io" }]).people).toBe(2);
    expect(facts([{ email: "info@x.io" }, { email: "support@y.io" }, { email: "no-reply@y.io" }]).people).toBe(0);
    expect(facts({ note: "a@x.io b@y.io", email: "not an address" }).people).toBe(0);
  });

  it("knows a refusal that comes with status 200, and an answer that says nothing", () => {
    for (const value of [
      { error: "Unauthorized" },
      { success: false, data: null },
      { status: 401, message: "no" },
      { code: "403" },
      { status: "error" },
      { errors: [{ message: "x" }] },
      // As other systems say it (independent review).
      { errcode: 40001, errmsg: "invalid credential, access_token is invalid" },
      { error_code: 401, error_message: "Unauthorized" },
      { Success: false, ErrorCode: "AUTH_REQUIRED", Data: null },
      { isSuccess: false, errorMessage: "Please sign in" },
      { status: "UNAUTHENTICATED", trace: "x" },
      { status: "401 Unauthorized", trace: "x" },
      { response: { status: 401, trace: "x" } },
      { fault: { faultstring: "x" } },
      { loggedIn: false, loginUrl: "/login" },
      { meta: { code: 403 }, data: { hint: "x" } },
      { msg: "token expired", hint: "x" },
      { id: 4, jsonrpc: "2.0", error: { code: 5 } },
    ]) {
      expect(facts(value).denies, JSON.stringify(value)).toBe(true);
    }
    for (const value of [
      { status: "ok" },
      { status: "active", id: 1 },
      { success: true },
      { error: null },
      { code: 0 },
      { errcode: 0, errmsg: "ok", data: [1] },
      { error: 0, errorCode: "00", data: [1] },
      // A record that says of itself that it failed, and a post code.
      { id: 9, status: "failed", amount: 5 },
      { id: 9, code: 40115, city: "Bandung" },
      { id: 9, authorized: false, amount: 5 },
      { id: 9, title: "Access denied", description: "No sign in required" },
      { id: 9, message: "Welcome back", error_count: 0 },
    ])
      expect(facts(value).denies, JSON.stringify(value)).toBe(false);
    for (const value of [
      [],
      {},
      { status: "ok", uptime: 5 },
      { data: [] },
      { message: "Welcome" },
      "[null]",
      { data: [], total: 0, page: 1 },
      { data: { items: [], total: 0, page: 1 } },
    ])
      expect(facts(value).data, JSON.stringify(value)).toBe(false);
    for (const value of [[1], { data: [1] }, { status: "ok", orders: [{ id: 1 }] }, { user: { name: "Jane" } }])
      expect(facts(value).data, JSON.stringify(value)).toBe(true);
  });

  it("knows a refusal for want of a sign-in from another", () => {
    for (const value of [
      { status: 401 },
      { error: "Unauthorized" },
      { success: false, message: "Please sign in" },
      { loggedIn: false },
    ])
      expect(facts(value).refuses, JSON.stringify(value)).toBe(true);
    for (const value of [{ status: 404 }, { error: "not found" }, { success: false }, { id: 1 }])
      expect(facts(value).refuses, JSON.stringify(value)).toBe(false);
  });

  it("reads the identifiers of a list's first records, and paths", () => {
    expect(facts([{ id: 1001 }, { id: 1002 }, { id: 1003 }]).ids).toEqual(["1001", "1002"]);
    expect(facts({ data: { items: [{ _id: "65f0c0ffee65f0c0ffee65f0" }] }, meta: { page: 1 } }).ids).toEqual([
      "65f0c0ffee65f0c0ffee65f0",
    ]);
    expect(facts({ orders: [{ id: 1 }], users: [{ id: 2 }] }).ids).toEqual([]);
    expect(facts([{ id: "../../etc" }, { id: -4 }, { id: 1.5 }, { id: "s3cr3t-t0ken" }]).ids).toEqual([]);
    expect(facts({ next: "/v1/orders?page=2", self: `https://${HOST}/v1`, note: "a/b" }).paths.toSorted()).toEqual([
      "/v1/orders?page=2",
      `https://${HOST}/v1`,
    ]);
  });

  it("knows an API description, an introspection answer and two operator pages", () => {
    const description = facts({
      openapi: "3.0.0",
      paths: { "/users": { get: {} } },
      components: { examples: { a: { password: "hunter2!", email: "a@x.io" } } },
    });
    expect(description).toMatchObject({ secrets: [], people: 0, description: { endpoints: [{ path: "/users" }] } });
    expect(facts({ data: { __schema: { queryType: { name: "Query" } } } }).introspection).toBe(true);
    expect(facts({ errors: [{ message: "introspection is off" }] }).introspection).toBe(false);
    expect(facts({ activeProfiles: [], propertySources: [] }).operator).toBe("env");
    expect(facts({ cmdline: ["app"], memstats: {} }).operator).toBe("vars");
  });

  it("is bounded and never throws, whatever the body is", () => {
    const deep = `${'{"a":'.repeat(5000)}1${"}".repeat(5000)}`;
    const started = Date.now();
    for (const text of [
      "",
      "<html>",
      "{",
      deep,
      '{"__proto__":{"password":"x1y2z3"},"constructor":1}',
      `[${'{"email":"a@b.io","password":"p4ssw0rd"},'.repeat(12_000)}`,
      `["${"/".repeat(500_000)}"]`,
      `{"password":"${"a".repeat(500_000)}"}`,
      `{"email":"${"a@".repeat(250_000)}"}`,
    ]) {
      expect(() => bodyFacts(text, HOST)).not.toThrow();
    }
    expect(Date.now() - started).toBeLessThan(5000);
    expect(bodyFacts("plain", HOST)).toMatchObject({ json: null, data: false, description: null });
  });
});
