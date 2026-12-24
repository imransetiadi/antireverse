import { type CampaignAccount, type CampaignEndpoint, namesAdministrators } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 62: an endpoint for administrators that answers somebody who is none — anybody, or test account A — each
// against APIs that have the weakness and against those that only look like it.

const json = (value: unknown, status = 200): FakeAnswer => ({ status, body: JSON.stringify(value) });
const none = json({ error: "not found" }, 404);
const signIn = json({ error: "sign in first" }, 401);
const forbidden = json({ error: "administrators only" }, 403);
const USERS = json({
  data: [
    { id: 7, name: "Ana" },
    { id: 8, name: "Budi" },
  ],
});

const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
const B: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-b-2" };
type Who = "A" | "B" | null;
type Api = (path: string, who: Who) => FakeAnswer;
const run = (api: Api, paths: readonly (string | CampaignEndpoint)[], options: ScanOptions = {}) =>
  scan(
    (asked, _n, headers) =>
      api(
        new URL(asked, "https://target.example").pathname,
        headers.authorization === A.value ? "A" : headers.authorization === B.value ? "B" : null,
      ),
    { endpoints: paths.map((path) => (typeof path === "string" ? { path } : path)), ...options },
  );
type Result = Awaited<ReturnType<typeof run>>;
const NAME = "administrator_endpoint_open";
const of = (result: Result) => result.findings.filter((finding) => finding.class === NAME);
const asked = (result: Result, path: string) => result.targets.filter((target) => target === path).length;

/** An API that asks everybody to sign in, and has `pages` for whoever is signed in. */
const behind =
  (pages: Readonly<Record<string, FakeAnswer>>, otherwise = none): Api =>
  (path, who) =>
    who === null ? signIn : (pages[path] ?? otherwise);

const word = (n: number) => String(n).replace(/\d/g, (digit) => "abcdefghij"[Number(digit)] as string);

describe("an endpoint for administrators (SC-22)", () => {
  it("opens for account A: found, confirmed, nothing of the answer kept", async () => {
    const api = behind({ "/v1/orders": json({ data: [{ id: 1 }] }), "/v1/admin/users": USERS });
    const result = await run(api, ["/v1/orders", "/v1/admin/users"], { accounts: [A] });
    expect(of(result)).toMatchObject([
      { path: "/v1/admin/users", source: "listed", state: "confirmed", evidence: { account: "A", excerpt: "" } },
    ]);
    expect(JSON.stringify(of(result))).not.toContain("Budi");
  });

  it("opens for anybody: found without a test account", async () => {
    const api: Api = (path) => (path === "/backoffice/jobs" ? json({ jobs: [{ id: 3, state: "ran" }] }) : none);
    const [finding, more] = of(await run(api, ["/backoffice/jobs"]));
    expect([finding?.path, finding?.state, finding?.evidence.account, more]).toEqual([
      "/backoffice/jobs",
      "confirmed",
      undefined,
      undefined,
    ]);
  });

  it("is one because the API's description says so, before or after it was asked for", async () => {
    const description = json({
      openapi: "3.0.3",
      paths: { "/v1/audit-log": { get: { tags: ["Admin"], responses: {} } } },
    });
    const api: Api = (path, who) =>
      path === "/openapi.json" ? description : who === null ? signIn : path === "/v1/audit-log" ? USERS : none;
    for (const listed of [[], ["/v1/audit-log"]])
      expect(of(await run(api, listed, { accounts: [A] })).map((one) => one.path)).toEqual(["/v1/audit-log"]);
  });

  it.each<[string, Api]>([
    ["refuses account A", (path, who) => (who === null ? signIn : path === "/v1/admin/users" ? forbidden : none)],
    ["gives every address the same data", (_, who) => (who === null ? signIn : USERS)],
    ["has nothing to show", behind({ "/v1/admin/users": json({ data: [], total: 0 }) })],
    ["has an empty list and says when", behind({ "/v1/admin/users": json({ data: [], total: 0, at: "2026-12-24" }) })],
    ["says no with status 200", behind({ "/v1/admin/users": json({ success: false, error: "Not allowed" }) })],
    ["fails", behind({ "/v1/admin/users": json({ error: "x" }, 500) })],
  ])("no Finding where it %s", async (_, api) => {
    expect(of(await run(api, ["/v1/admin/users"], { accounts: [A] }))).toEqual([]);
  });

  it("no Finding for the page about oneself and the state of the system", async () => {
    const pages = Object.fromEntries(
      ["/v1/admin/me", "/v1/admin/profile", "/v1/admin/health", "/v1/admin/version"].map((path) => [path, USERS]),
    );
    expect(of(await run(behind(pages), Object.keys(pages), { accounts: [A] }))).toEqual([]);
  });

  it.each(["/v1/admin/login", "/v1/admin/sign-in", "/v1/admin/sso", "/v1/admin/csrf-token", "/v1/admin/session"])(
    "no Finding for %s, which has to be open",
    async (path) => {
      const api: Api = (asked) => (asked === path ? json({ methods: ["password", "sso"] }) : signIn);
      expect(of(await run(api, [path], { accounts: [A] }))).toEqual([]);
    },
  );

  it("one page at every address below /v1/admin is none, and says nothing of the address itself", async () => {
    const shell = json({ app: "Back office", build: "1.2.3" });
    const every: Api = (path, who) => (who === null ? signIn : /^\/v1\/admin(?:\/|$)/.test(path) ? shell : none);
    expect(of(await run(every, ["/v1/admin"], { accounts: [A] }))).toEqual([]);
    const one = await run(behind({ "/v1/admin": shell }), ["/v1/admin"], { accounts: [A] });
    expect(of(one)).toMatchObject([{ path: "/v1/admin", state: "confirmed" }]);
  });

  it("no second Finding where the declared sign-in is not enforced", async () => {
    const api: Api = (path) => (path === "/v1/admin/users" ? USERS : none);
    const result = await run(api, [{ path: "/v1/admin/users", secured: true }]);
    const classes = result.findings.map((one) => one.class);
    expect([classes.includes("declared_auth_missing"), classes.includes(NAME)]).toEqual([true, false]);
  });

  it("ten at most, of different parts of the API", async () => {
    const paths = [...Array(14).keys()].map((n) => `/v1/admin/part${"abcdefghijklmn"[n]}`);
    paths.push("/v2/admin/late");
    const result = await run(behind(Object.fromEntries(paths.map((path) => [path, USERS]))), paths, { accounts: [A] });
    expect(of(result)).toHaveLength(10);
    expect(of(result).map((one) => one.path)).toContain("/v2/admin/late");
  });

  it("asks for one made-up address beside neighbours, and for none where nobody got data", async () => {
    const made = (result: Result) => result.targets.filter((one) => /^\/v1\/admin\/airverse-/.test(one)).length;
    const pages = { "/v1/admin/users": USERS, "/v1/admin/orders": USERS };
    expect(made(await run(behind(pages), Object.keys(pages), { accounts: [A] }))).toBe(1);
    expect(made(await run(behind({}), Object.keys(pages), { accounts: [A] }))).toBe(0);
  });

  it("asks for the made-up address as whoever got the data", async () => {
    // Open to anybody at one address; whoever is signed in is greeted the same way at every other one.
    const api: Api = (path, who) =>
      path === "/v1/admin/jobs"
        ? json({ jobs: [{ id: 3 }] })
        : !path.startsWith("/v1/admin/")
          ? none
          : who === null
            ? signIn
            : USERS;
    const result = await run(api, ["/v1/admin/jobs", "/v1/admin/welcome"], { accounts: [A] });
    expect(of(result).map((one) => one.path)).toEqual(["/v1/admin/jobs"]);
  });

  it("is counted as a check that ran where one was asked for, and as inconclusive where it cannot be read", async () => {
    const checks = async (path: string, answer: FakeAnswer) =>
      (await run((one) => (one === path ? answer : none), [path])).checks;
    const unread = { ...USERS, headers: { "content-encoding": "gzip" } };
    const [ran, other] = [await checks("/v1/admin/users", signIn), await checks("/v1/orders", signIn)];
    expect([ran.ran, ran.inconclusive]).toEqual([other.ran + 1, other.inconclusive]);
    const [cannot, elsewhere] = [await checks("/v1/admin/users", unread), await checks("/v1/orders", unread)];
    expect([cannot.ran, cannot.inconclusive]).toEqual([elsewhere.ran, elsewhere.inconclusive + 1]);
  });

  it.each<[string, FakeAnswer]>([
    ["fails", json({ error: "x" }, 503)],
    ["cannot be read", { ...USERS, headers: { "content-encoding": "gzip" } }],
  ])("is neither found nor clean where the made-up address beside it %s", async (_, control) => {
    const api =
      (beside: FakeAnswer): Api =>
      (path, who) =>
        who === null ? signIn : path === "/v1/admin/users" ? USERS : /\/admin\/airverse-/.test(path) ? beside : none;
    const [clean, open] = [
      await run(api(USERS), ["/v1/admin/users"], { accounts: [A] }),
      await run(api(control), ["/v1/admin/users"], { accounts: [A] }),
    ];
    expect([of(clean), of(open)]).toEqual([[], []]);
    expect(open.checks.inconclusive).toBe(clean.checks.inconclusive + 1);
  });
});

describe("account A is an administrator by its own profile", () => {
  const with_ = (profile: unknown) => behind({ "/v1/me": json(profile), "/v1/admin/users": USERS });
  it.each([
    [{ id: 7, role: "admin" }],
    [{ id: 7, roles: ["USER", "ROLE_ADMIN"] }],
    [{ data: { id: 7, isAdmin: true } }],
    [{ user: { id: 7, name: "Ana", role: { id: 1, name: "Administrator" } } }],
    [{ id: 7, is_superuser: 1 }],
    [{ email: "ana@acme.example", groups: [{ name: "Super Admin" }] }],
    [{ status: "success", data: { user: { id: 7, role: "admin" } } }],
    [{ data: { type: "users", id: "7", attributes: { name: "Ana", role: "admin" } } }],
    [{ sub: "a1", email: "ana@acme.example", realm_access: { roles: ["admin"] } }],
    [{ id: 7, permissions: { pull: true, admin: true } }],
    [{ id: 7, role: { id: 1, title: "Administrator" } }],
    [{ id: 7, accessLevel: "admin" }],
    [{ id: 7, is_staff: true }],
  ])("%j: nothing is reported for A, and the report says it", async (profile) => {
    const result = await run(with_(profile), ["/v1/me", "/v1/admin/users"], { accounts: [A] });
    expect(of(result)).toEqual([]);
    expect(result.coverage.accounts).toMatchObject({ administrator: true });
    // What was not tested is not clean.
    expect(result.state.checks.get(NAME)).toBe("inconclusive");
  });

  it("is known before the others are asked for, however large the API is", async () => {
    const parts = [...Array(390).keys()].map((n) => `/v1/part${word(n)}`);
    const all = ["/v1/admin/users", ...parts, "/v1/me"];
    const pages = { ...Object.fromEntries(all.map((path) => [path, USERS])), "/v1/me": json({ id: 7, role: "admin" }) };
    const result = await run(behind(pages), all, { accounts: [A] });
    expect(of(result)).toEqual([]);
    expect(result.coverage.accounts).toMatchObject({ administrator: true });
  });

  it("asks for no address that nobody told with the account of an administrator", async () => {
    const pages = { "/v1/me": json({ id: 7, role: "admin" }), "/v1/orders": USERS, "/v1/admin/users": USERS };
    const result = await run(behind(pages), ["/v1/me", "/v1/orders"], { accounts: [A] });
    const asA = result.rows.filter((row) => row.account === "A" && row.target?.includes("admin"));
    expect(asA).toEqual([]);
  });

  it.each([
    [{ id: 7, role: "buyer" }],
    [{ id: 7, isAdmin: false, name: "Admin" }],
    [{ id: 7, role: "non-admin" }],
    [{ id: 7, contact: "admin@acme.example", roles: [] }],
    [{ id: 7, permissions: { pull: true, admin: false } }],
    [{ id: 7, role: "owner", is_staff: false }],
  ])("%j is an ordinary one", async (profile) => {
    const result = await run(with_(profile), ["/v1/me", "/v1/admin/users"], { accounts: [A] });
    expect(of(result)).toHaveLength(1);
    expect(result.coverage.accounts).not.toHaveProperty("administrator");
  });

  it("what is open to anybody is reported all the same", async () => {
    const api: Api = (path, who) =>
      path === "/v1/admin/users"
        ? USERS
        : who === null
          ? signIn
          : path === "/v1/me"
            ? json({ id: 7, role: "admin" })
            : none;
    expect(of(await run(api, ["/v1/me", "/v1/admin/users"], { accounts: [A] }))).toMatchObject([
      { path: "/v1/admin/users", state: "confirmed" },
    ]);
  });
});

describe("addresses that nobody told", () => {
  const pages = {
    "/api/v1/orders": json({ data: [{ id: 1 }] }),
    "/api/v1/invoices": json({ data: [{ id: 2 }] }),
    "/api/v1/admin/orders": USERS,
  };
  const listed = ["/api/v1/orders", "/api/v1/invoices"];

  it("the usual ones and those of known collections are asked for as account A too", async () => {
    // One API answers every address with "sign in", the other knows its own.
    const knows: Api = (path, who) => (Object.hasOwn(pages, path) ? behind(pages)(path, who) : none);
    for (const api of [behind(pages), knows]) {
      const result = await run(api, listed, { accounts: [A] });
      expect(of(result)).toMatchObject([{ path: "/api/v1/admin/orders", source: "seed", state: "confirmed" }]);
      expect(result.coverage.found.seed).toBe(1);
    }
  });

  it("are few, of the start that most endpoints have, and none where only what is listed may be asked for", async () => {
    const { "/api/v1/admin/orders": _, ...rest } = pages;
    const result = await run(behind(rest), [...listed, "/api/v1/carts", "/api/v1/notes"], { accounts: [A] });
    const guessed = [...new Set(result.targets.filter((target) => /\/admin(?:\/|$)/.test(target)))];
    expect(guessed.filter((path) => !path.includes("airverse-")).sort()).toEqual([
      "/api/v1/admin/carts",
      "/api/v1/admin/invoices",
      "/api/v1/admin/orders",
      "/api/v1/admin/users",
    ]);
    const passive = await run(behind(pages), listed, { accounts: [A], intensity: "passive" });
    expect(passive.targets.filter((target) => target.includes("admin"))).toEqual([]);
    const excluded = await run(behind(pages), listed, { accounts: [A], exclusions: ["/api/v1/admin"] });
    expect(excluded.targets.filter((target) => target.includes("admin"))).toEqual([]);
  });

  it("are no endpoints of an API that has none of them", async () => {
    const { "/api/v1/admin/orders": _, ...rest } = pages;
    const result = await run(behind(rest), listed, { accounts: [A] });
    expect(result.coverage).toMatchObject({ found: { listed: 2, seed: 0 }, tested: 2 });
    expect(of(result)).toEqual([]);
  });
});

describe("on a large API", () => {
  /** `size` endpoints behind a sign-in, each with a value to test, and two for administrators that are longer. */
  const large = (size: number) => {
    const all = [...Array(size).keys()].map((n) => `/v1/part${word(n)}`);
    all.push("/v1/admin/users", "/v1/admin/reports/monthly");
    return {
      api: behind(Object.fromEntries(all.map((path) => [path, USERS]))),
      endpoints: all.map((path) => ({ path, query: [{ name: "q", value: "lamp" }] })),
    };
  };

  it.each([150, 300])("of %i endpoints the known ones for administrators are judged", async (size) => {
    const { api, endpoints } = large(size);
    const result = await run(api, endpoints, { accounts: [A] });
    expect(of(result)).toMatchObject([{ state: "confirmed" }, { state: "confirmed" }]);
    // What was kept back for repeats is what they take: no guess is sent.
    expect(asked(result, "/v1/admin")).toBe(0);
  });

  it("costs the other tests nothing: they are sent before the first request of these", async () => {
    const { api, endpoints } = large(90);
    const result = await run(api, endpoints, { accounts: [A] });
    // The name of the control is random and may hold a "29" of its own.
    const isControl = (target: string) => target.startsWith("/v1/admin/airverse-");
    const control = result.targets.findIndex(isControl);
    const last = result.targets.findLastIndex((target) => !isControl(target) && /%27|%5B|29/.test(target));
    expect(last).toBeGreaterThan(0);
    expect(control).toBeGreaterThan(last);
  });

  it("asks for at most ten of them as account A before the others", async () => {
    const some = [...Array(14).keys()].map((n) => `/v1/admin/area${word(n + 10)}`);
    const all = ["/v1/orders", "/v1/carts", ...some];
    const result = await run(behind(Object.fromEntries(all.map((path) => [path, USERS]))), all, { accounts: [A] });
    const asA = result.rows.filter((row) => row.account === "A" && row.source === "listed").map((row) => row.target);
    // The first one shows that the credential works.
    expect(asA[0]).toBe("/v1/orders");
    expect(asA.slice(1, 11).filter((target) => target?.startsWith("/v1/admin/"))).toHaveLength(10);
    expect(asA[11]).toBe("/v1/carts");
  });

  it.each([401, 403, 404])("an API that refuses A there with %i keeps its other tests", async (status) => {
    const some = [...Array(25).keys()].map((n) => `/v1/admin/area${word(n + 10)}`);
    const api: Api = (path, who) =>
      who === null
        ? signIn
        : path.startsWith("/v1/admin/")
          ? json({ error: "administrators only" }, status)
          : path === "/v1/orders"
            ? json({ data: [{ id: who === "A" ? 501 : 502, name: "Lamp" }] })
            : path === "/v1/orders/501"
              ? json({ id: 501, name: "Lamp" })
              : none;
    const result = await run(api, [...some, "/v1/orders", "/v1/orders/501"], { accounts: [A, B] });
    expect(result.findings.map((one) => one.class)).toContain("object_access_crossed");
    expect(result.coverage.accounts).toMatchObject({ not_accepted: [], expired: [] });
  });

  it("is not clean where some of the known ones were never asked for as A", async () => {
    const parts = [...Array(330).keys()].map((n) => `/v1/part${word(n)}`);
    const some = [...Array(40).keys()].map((n) => `/v1/admin/area${word(n + 10)}`);
    const pages = Object.fromEntries([...some.slice(10), ...parts].map((path) => [path, USERS]));
    const all = [...some, ...parts].map((path) => ({ path, query: [{ name: "q", value: "lamp" }] }));
    const result = await run(behind(pages), all, { accounts: [A] });
    expect(of(result)).toEqual([]);
    expect(result.state.checks.get(NAME)).toBe("inconclusive");
  });

  it("records of A that it finds last are tried as B too", async () => {
    const mine = (who: Who) => json({ data: [{ id: who === "A" ? 501 : 502, name: "Lamp" }] });
    const api: Api = (path, who) =>
      who === null
        ? signIn
        : path === "/v1/orders"
          ? json({ data: [{ id: who === "A" ? 1 : 2 }] })
          : path === "/v1/admin/orders"
            ? mine(who)
            : path === "/v1/admin/orders/501"
              ? json({ id: 501, name: "Lamp" })
              : none;
    const result = await run(api, ["/v1/orders"], { accounts: [A, B] });
    expect(result.findings.map((one) => `${one.class} ${one.path}`)).toContain(
      "object_access_crossed /v1/admin/orders/501",
    );
  });

  it("has a place in the report when another class fills it", async () => {
    // Fifty-five open records of people, and one endpoint for administrators.
    const people = [...Array(55).keys()].map((n) => `/v1/list${word(n + 10)}`);
    const card = json([{ email: "ana@acme.example" }, { email: "budi@acme.example" }]);
    const api: Api = (path) => (path === "/v1/admin/jobs" ? USERS : people.includes(path) ? card : none);
    const result = await run(api, [...people, "/v1/admin/jobs"]);
    expect(of(result)).toMatchObject([{ path: "/v1/admin/jobs", state: "confirmed" }]);
    // The places that the other four kept go back to the class that had no room.
    expect(result.findings).toHaveLength(50);
    expect(result.findings.every((finding) => finding.state === "confirmed")).toBe(true);
    // Fifty-five lists, the missing header of the host and this one: seven have no place.
    expect(result.state.omitted).toBe(7);
    const passive = await run(api, people, { intensity: "passive" });
    expect(passive.findings).toHaveLength(50);
  });

  it("keeps no place for a class that will not be tested any more, because the Campaign was stopped", async () => {
    const people = [...Array(55).keys()].map((n) => `/v1/list${word(n + 10)}`);
    const card = json([{ email: "ana@acme.example" }, { email: "budi@acme.example" }]);
    const api: Api = (path) => (people.includes(path) ? card : none);
    const all = await run(api, people);
    // Right after the last of them was read, long before the tests that places are kept for.
    const last = Math.max(...people.map((path) => all.targets.indexOf(path)));
    const result = await run(api, people, { stopAfter: last + 3 });
    expect([result.end, result.findings.length]).toEqual(["owner_stop", 50]);
    expect(result.findings.filter((finding) => finding.state === "unverified").length).toBeGreaterThan(0);
  });

  it("keeps no place from a class that has no Finding yet", async () => {
    // Fifty-five open lists of people, and then one endpoint that fails on a quote.
    const people = [...Array(55).keys()].map((n) => `/v1/list${word(n + 10)}`);
    const card = json([{ email: "ana@acme.example" }, { email: "budi@acme.example" }]);
    const failure = { status: 500, body: "ERROR: unterminated quoted string at or near" };
    const result = await scan(
      (asked) => {
        const url = new URL(asked, "https://target.example");
        if (people.includes(url.pathname)) return card;
        return url.pathname !== "/v1/find" ? none : (url.searchParams.get("q") ?? "").includes("'") ? failure : USERS;
      },
      { endpoints: [...people.map((path) => ({ path })), { path: "/v1/find", query: [{ name: "q", value: "lamp" }] }] },
    );
    expect(result.findings.map((finding) => finding.class)).toContain("database_error");
  });
});

describe("which address is for administrators", () => {
  it.each([
    ...["/admin", "/api/admin", "/api/v2/admins", "/v1/admin/users", "/shop/admin/orders", "/Administrator/logs"],
    ...["/v1/super-admin/tenants", "/back_office/jobs", "/v1/sysadmin/1", "/superuser/x"],
  ])("%s", (path) => expect(namesAdministrators(path)).toBe(true));
  it.each([
    ...[
      "/",
      "/v1/users/admin",
      "/v1/users/admin/posts",
      "/v1/roles/admin",
      "/v1/administer",
      "/v1/admin-fees",
      "/v1/badminton/courts",
      "/api/v1/repos/admin/website",
      "/v1/faculties/administration/courses",
      "/v1/docs/admin/setup",
      "/v1/channels/admin/messages",
      "/u/admin/posts",
    ],
    ...["/v1/staff", "/account/manage", "/v1/orders"],
  ])("not %s", (path) => expect(namesAdministrators(path)).toBe(false));
});
