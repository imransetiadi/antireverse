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
    // One odd member takes nothing of what the rest of the answer says (slice 62).
    for (const admin of [{ toString: 1 }, { toString: null, valueOf: 1 }])
      expect(secrets({ id: 1, password: "letmein", admin })).toEqual(["password"]);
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

// Slice 55: whose record it is, and whether a list is all there is. A list that may go on on a later page proves
// nothing about a record that it does not show.
describe("the records a signed-in answer shows", () => {
  const records = (value: unknown) => bodyFacts(JSON.stringify(value), HOST).records;
  const of = (n: number) => Array.from({ length: n }, (_, i) => ({ id: i + 1 }));

  it("are the identifiers of its list, all of them, whatever kind they are", () => {
    expect(records([{ id: 9001 }, { id: "INV-7" }, { _id: "5f" }, { uuid: "a-b", id: 4 }])).toEqual({
      ids: ["9001", "INV-7", "5f", "4", "a-b"],
      size: 4,
      whole: true,
    });
    expect(records({ data: { items: [{ id: 1 }] } })).toEqual({ ids: ["1"], size: 1, whole: true });
    expect(records({ id: 5, name: "x" })).toBeNull();
    expect(records("text")).toBeNull();
  });

  it("an empty list is a whole one", () => {
    expect(records([])).toEqual({ ids: [], size: 0, whole: true });
    expect(records({ data: [], total: 0 })).toEqual({ ids: [], size: 0, whole: true });
    // Two empty lists: which one is meant is not known.
    expect(records({ data: [], errors: [] })).toBeNull();
  });

  it("a list that says that there is more is not whole", () => {
    for (const more of [
      { total: 9 },
      { meta: { totalCount: 9 } },
      { data: { total: "9" } },
      { has_more: true },
      { page: { hasNextPage: true } },
      { next: "/v1/x?page=2" },
      { links: { next: "/v1/x?page=2" } },
      { next_cursor: "abc" },
      { pagination: { pages: 3 } },
      { limit: 3 },
      // The ways that the independent review found missing.
      { isLast: false },
      { truncated: true },
      { total_entries: 40 },
      { recordsTotal: 40 },
      { num_pages: 8 },
      { total: { value: 40, relation: "eq" } },
      { next_page_url: "https://shop.example/x?page=2" },
      { nextPageUrl: "/x?page=2" },
      { paging: { cursors: { before: "a", after: "b" } } },
      { links: { self: "/x?page=1", last: "/x?page=8" } },
      { page: 2 },
      { offset: 40 },
      { pageInfo: { endCursor: "abc", hasNextPage: true } },
      { results_remaining: 4 },
      { "@odata.nextLink": "x" },
      { incomplete_results: true },
    ])
      expect(records({ items: of(3), ...more }), JSON.stringify(more)).toMatchObject({ whole: false });
  });

  it("the headers of the answer say it too", () => {
    const read = (headers: Record<string, string | string[]>, status = 200, n = 3) =>
      bodyFacts(JSON.stringify(of(n)), HOST, { status, headers }).records?.whole;
    for (const headers of [
      { link: '<https://shop.example/x?page=2>; rel="next", <https://shop.example/x?page=9>; rel="last"' },
      { link: ["</a>; rel=preload", "</x?page=2>; rel=next"] },
      { "x-total-count": "40" },
      { "x-total": "40" },
      { "x-total-pages": "8" },
      { "x-next-page": "2" },
      { "content-range": "items 0-2/40" },
      { "content-range": "items 0-2/*" },
      { "x-pagination": '{"TotalCount":40,"PageSize":3}' },
      { "x-has-more": "true" },
    ])
      expect(read(headers as never), JSON.stringify(headers)).toBe(false);
    expect(read({}, 206)).toBe(false);
    for (const headers of [
      {},
      { "x-total-count": "3" },
      { "x-next-page": "", "x-prev-page": "", "x-page": "1" },
      { link: "</x?page=1>; rel=first" },
      { "x-ratelimit-remaining": "99", "retry-after": "3", "content-length": "90" },
    ])
      expect(read(headers as never), JSON.stringify(headers)).toBe(true);
    expect(read({ "x-total-count": "20" }, 200, 20)).toBe(true);
  });

  it("one that says that there is no more is, however long it is", () => {
    for (const all of [
      { total: 20 },
      { total: 20, limit: 20, has_more: false, next: null },
      { meta: { total: 20, pages: 1 } },
      { limit: 50 },
      { isLast: true },
      // Laravel, Spring, a search engine.
      {
        links: { first: "/x?page=1", last: "/x?page=1", prev: null, next: null },
        meta: { current_page: 1, from: 1, last_page: 1, path: "/x", per_page: 25, to: 20, total: 20 },
      },
      { totalElements: 20, totalPages: 1, last: true, first: true, number: 0, size: 50, numberOfElements: 20 },
      { total: { value: 20, relation: "eq" }, took: 3 },
    ])
      expect(records({ items: of(20), ...all }), JSON.stringify(all)).toMatchObject({ whole: true });
  });

  it("one that says nothing and is as long as a page usually is may go on", () => {
    for (const n of [10, 20, 25, 50, 100]) expect(records(of(n))).toMatchObject({ whole: false });
    for (const n of [1, 9, 11, 37]) expect(records(of(n))).toMatchObject({ whole: true });
    expect(records(of(201))).toMatchObject({ whole: false });
  });

  it("an entry without an identifier leaves it open which record that is", () => {
    expect(records([{ id: 1 }, { name: "x" }])).toEqual({ ids: ["1"], size: 2, whole: false });
  });

  it("identifiers go by other names and have other shapes too", () => {
    expect(records([{ Id: 5 }, { ID: "B-2" }])).toMatchObject({ ids: ["5", "B-2"], whole: true });
    // The first member of a record is its own; the others name what it belongs to.
    expect(records([{ invoice_id: 7, customer_id: 71 }])).toMatchObject({ ids: ["7"], whole: true });
    expect(records([{ invoiceId: 7, customerId: 71 }])).toMatchObject({ ids: ["7"], whole: true });
    expect(records([{ text: "x", customer_id: 71 }])).toMatchObject({ ids: [], size: 1, whole: false });
    const first = (value: unknown) => bodyFacts(JSON.stringify(value), HOST).ids;
    expect(first([{ id: "inv_1a2b3c4d" }, { id: "inv_5e6f7a8b" }])).toEqual(["inv_1a2b3c4d", "inv_5e6f7a8b"]);
    expect(first([{ invoice_id: 7 }])).toEqual(["7"]);
    expect(first([{ id: "price_list" }])).toEqual([]);
  });

  it("the record an answer is has identifiers of its own, also one level in", () => {
    const own = (value: unknown) => bodyFacts(JSON.stringify(value), HOST).own;
    expect(own({ id: 71, name: "A" })).toEqual(["71"]);
    expect(own({ data: { id: "u-1", uuid: "x-y" } })).toEqual(["u-1", "x-y"]);
    expect(own({ user: { _id: "5f" }, token: "x" })).toEqual(["5f"]);
    expect(own({ total: 1, item: null })).toEqual([]);
    expect(own([{ id: 1 }])).toEqual([]);
    expect(own({ id: { nested: 1 } })).toEqual([]);
  });
});

describe("the values of a record, to compare two answers", () => {
  const fields = (value: unknown) => bodyFacts(JSON.stringify(value), HOST).fields;

  it("are kept as digests by name, without the empty and the hidden ones and without identifiers", () => {
    const some = fields({ id: 7, name: "Test Buyer", note: null, tags: [], email: "t***@x.example", card: "****1" });
    expect(Object.keys(some)).toEqual(["name"]);
    expect(JSON.stringify(some)).not.toContain("Test");
    expect(fields({ data: { id: 7, name: "Test Buyer" } })["data.name"]).toBe(some.name);
    expect(fields({ name: "Other" }).name).not.toBe(some.name);
    expect(
      Object.keys(
        fields([
          { id: 7, name: "a" },
          { id: 8, name: "b" },
        ]),
      ),
    ).toEqual(["0.name", "1.name"]);
  });
});

describe("what no signed-in client needs either", () => {
  const passwords = (value: unknown) => bodyFacts(JSON.stringify(value), HOST).passwords;

  it("is a password, its hash or salt, a private key, the secret of a second factor", () => {
    for (const name of ["password", "password_hash", "passwordSalt", "private_key", "totp_secret", "userPassword"])
      expect(passwords({ id: 1, [name]: "$2b$10$abcdefgh1" }), name).toEqual([name]);
  });

  it("is not the token or the key that the client works with, nor a masked value", () => {
    for (const name of ["access_token", "api_key", "client_secret", "refreshToken"])
      expect(passwords({ id: 1, [name]: "abcdefgh12345678" }), name).toEqual([]);
    expect(passwords({ id: 1, password: "********" })).toEqual([]);
  });

  it("is not an address, a rule, a date or a word about a password (independent review)", () => {
    for (const value of [
      { _links: { password: "/v1/me/password" } },
      { id: 1, password: "https://shop.example/reset" },
      { rules: { password: "min:12" } },
      { rules: { password: "string|min:12|confirmed" } },
      { id: 1, password: "not_set" },
      { id: 1, pwd: "/srv/app/current" },
      { password: "form.password_label" },
      { id: 1, password: "2026-12-01T10:00:00Z" },
    ])
      expect(passwords(value), JSON.stringify(value)).toEqual([]);
    for (const value of [
      { id: 1, password: "hunter" },
      { id: 1, password: "Summer:2026" },
      { id: 1, password: "correct-horse" },
      { password_hash: "$argon2id$v=19$m=65536" },
    ])
      expect(passwords(value), JSON.stringify(value)).toHaveLength(1);
  });
});
