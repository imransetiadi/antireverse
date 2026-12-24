import {
  CAMPAIGN_SCAN_ACCOUNT_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  type CampaignAccount,
  SCAN_FOREIGN_ORIGIN,
} from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { openCookies } from "../src/campaign/cookies.ts";
import { createScanState, scanJudge } from "../src/campaign/scan-host.ts";
import { type FakeAnswer, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

// Slice 57: who may read an answer from another website, an old version without the sign-in, a session cookie without
// its flags, a personal answer in a cache that many share. Small targets, one question each, through the real gate.

type Headers = Readonly<Record<string, string>>;
type Route = FakeAnswer | ((headers: Headers, target: string) => FakeAnswer);

const json = (value: unknown, headers: Record<string, string> = {}): FakeAnswer => ({
  body: JSON.stringify(value),
  headers,
});
const none: FakeAnswer = { status: 404, body: '{"error":"not found"}' };
const denied: FakeAnswer = { status: 401, body: '{"error":"sign in first"}' };
const A: CampaignAccount = { header: "authorization", value: "Bearer made-up-token-of-a-1" };
const signedIn = (answer: FakeAnswer) => (headers: Headers) => (headers.authorization === A.value ? answer : denied);

const target = (routes: Record<string, Route>) => (asked: string, _n: number, headers: Headers) => {
  const route = routes[asked.split("?")[0] as string] ?? none;
  return typeof route === "function" ? route(headers, asked) : route;
};
const run = (routes: Record<string, Route>, options: ScanOptions = {}) =>
  scan(target(routes), { endpoints: Object.keys(routes).map((path) => ({ path, query: [] })), ...options });
const of = (result: Awaited<ReturnType<typeof run>>, name: string) =>
  result.findings.filter((finding) => finding.class === name);

/** What was asked for without a word of another website. */
const plainTargets = (result: Awaited<ReturnType<typeof run>>) =>
  result.sent.filter((send) => send.foreignOrigin === undefined).map((send) => send.target);

/** The CORS headers of a server that lets in whoever asks. */
const reflecting = (headers: Headers): Record<string, string> =>
  headers.origin === undefined
    ? {}
    : { "access-control-allow-origin": headers.origin, "access-control-allow-credentials": "true", vary: "Origin" };

describe("another website that may read an answer (SC-14)", () => {
  it("is reported once for the host, with the two headers that say so, and confirmed by the same request", async () => {
    const all = (headers: Headers) => json({ offers: [1] }, reflecting(headers));
    const result = await run({ "/offers": all, "/prices": all, "/stores": all });
    const [finding, ...more] = of(result, "cross_origin_readable");
    expect(more).toEqual([]);
    expect(finding).toMatchObject({
      state: "confirmed",
      evidence: {
        foreign_origin: true,
        excerpt: "",
        headers: {
          "access-control-allow-origin": SCAN_FOREIGN_ORIGIN,
          "access-control-allow-credentials": "true",
        },
      },
    });
    const asked = result.rows.filter((row) => row.foreignOrigin === true);
    expect(asked.map((row) => row.source)).toEqual(["listed", "repeat"]);
  });

  it("is asked for on at most three endpoints, of different first parts, and only there", async () => {
    const plain = json({ offers: [1] });
    const routes = Object.fromEntries(
      ["/shop/a", "/shop/b", "/shop/c", "/news/a", "/news/b", "/help/a", "/jobs/a"].map((path) => [path, plain]),
    );
    const result = await run(routes);
    const asked = result.rows.filter((row) => row.foreignOrigin === true).map((row) => row.target);
    expect(asked).toHaveLength(CAMPAIGN_SCAN_LIMITS.foreignOriginMax);
    expect(new Set(asked.map((path) => path?.split("/")[1])).size).toBe(3);
    expect(of(result, "cross_origin_readable")).toEqual([]);
    expect(result.state.checks.get("cross_origin_readable")).toBe("clean");
  });

  it("is asked first where the plain answer speaks of other websites", async () => {
    const plain = json({ offers: [1] });
    const paths = ["/a/x", "/b/x", "/c/x", "/d/x", "/e/x"];
    for (const spoken of [{ vary: "Accept, Origin" }, { "access-control-allow-credentials": "true" }]) {
      const result = await run({
        ...Object.fromEntries(paths.map((path) => [path, plain])),
        "/z/x": (headers) => json({ offers: [1] }, { ...spoken, ...reflecting(headers) }),
      });
      expect(of(result, "cross_origin_readable")).toMatchObject([{ path: "/z/x", state: "confirmed" }]);
      expect(result.rows.filter((row) => row.foreignOrigin === true)).toHaveLength(2);
    }
  });

  it("routes that speak of other websites come before pages, also when they begin alike (review, 8)", async () => {
    const page: FakeAnswer = { headers: { "content-type": "text/html" }, body: "<html><title>Shop</title></html>" };
    const result = await run({
      "/": page,
      "/login": page,
      "/about": page,
      "/api/news": json({ news: [1] }, { vary: "Origin" }),
      "/api/orders": (headers) => json({ offers: [1] }, { vary: "Origin", ...reflecting(headers) }),
    });
    expect(of(result, "cross_origin_readable")).toMatchObject([{ path: "/api/orders", state: "confirmed" }]);
  });

  it("is no Finding without the visitor's cookies, for every website at once, or for a website of a list", async () => {
    for (const headers of [
      { "access-control-allow-origin": SCAN_FOREIGN_ORIGIN },
      { "access-control-allow-origin": "*", "access-control-allow-credentials": "true" },
      { "access-control-allow-origin": "https://shop.example", "access-control-allow-credentials": "true" },
      // No browser takes these for a yes.
      { "access-control-allow-origin": SCAN_FOREIGN_ORIGIN, "access-control-allow-credentials": "True" },
      { "access-control-allow-origin": `${SCAN_FOREIGN_ORIGIN}/`, "access-control-allow-credentials": "true" },
    ]) {
      const result = await run({ "/offers": json({ offers: [1] }, headers) });
      expect(of(result, "cross_origin_readable"), JSON.stringify(headers)).toEqual([]);
    }
  });

  it("is seen on the refusal of an endpoint that wants a sign-in, where no account was given (D-441)", async () => {
    const result = await run({
      "/offers": json({ offers: [1] }),
      "/me": (headers) => ({ ...denied, headers: reflecting(headers) }),
    });
    expect(of(result, "cross_origin_readable")).toMatchObject([{ path: "/me", state: "confirmed" }]);
  });

  it("is asked for as the account first, where it opened the endpoint", async () => {
    const result = await run(
      {
        "/offers": json({ offers: [1] }),
        "/orders": (headers) =>
          headers.authorization === A.value ? json({ id: 7, total: 3 }, reflecting(headers)) : denied,
      },
      { accounts: [A] },
    );
    expect(of(result, "cross_origin_readable")).toMatchObject([
      { path: "/orders", state: "confirmed", evidence: { account: "A", foreign_origin: true } },
    ]);
  });

  it("is never asked for at `passive`, whoever asks", async () => {
    const all = (headers: Headers) => json({ offers: [1] }, reflecting(headers));
    const result = await run({ "/offers": all }, { intensity: "passive" });
    expect(result.sent.filter((send) => send.foreignOrigin !== undefined)).toEqual([]);
    const ask = { path: "/offers", source: "listed", foreignOrigin: true };
    expect(scanJudge(createScanState("passive", "allowed"))(ask)).toEqual({ ok: false, reason: "malformed_probe" });
    expect(scanJudge(createScanState("safe-active", "none"))(ask)).toMatchObject({ ok: true, foreignOrigin: true });
  });
});

describe("an old version without the sign-in (SC-15)", () => {
  const records = json({ data: [{ id: 7001, amount: 950 }] });

  it("is asked for without a sign-in, compared with a made-up path beside it, and confirmed", async () => {
    const result = await run(
      { "/api/v3/payouts": denied, "/api/v2/payouts": denied, "/api/v1/payouts": records },
      {
        endpoints: [{ path: "/api/v3/payouts", query: [] }],
      },
    );
    expect(of(result, "old_version_open")).toMatchObject([
      { path: "/api/v1/payouts", state: "confirmed", source: "seed", evidence: { status: 200, excerpt: "" } },
    ]);
    // The version right before it, then the first.
    const asked = plainTargets(result).filter((path) => /v\d\/payouts$/.test(path));
    expect(asked).toEqual(["/api/v3/payouts", "/api/v2/payouts", "/api/v1/payouts", "/api/v1/payouts"]);
    expect(result.rows.some((row) => row.source === "control" && row.target?.startsWith("/api/v1/airverse-"))).toBe(
      true,
    );
    expect(JSON.stringify(result.findings)).not.toContain("7001");
  });

  it("is no Finding where every path of the old version is answered with data", async () => {
    const result = await scan(
      (asked) => (asked.startsWith("/v1/") ? records : asked.startsWith("/v2/") ? denied : none),
      { endpoints: [{ path: "/v2/payouts", query: [] }] },
    );
    expect(of(result, "old_version_open")).toEqual([]);
    expect(result.state.checks.get("old_version_open")).toBe("clean");
  });

  it("is no Finding where the old version refuses, is gone, or says only where to go", async () => {
    for (const old of [
      denied,
      { status: 410, body: '{"error":"gone"}' },
      { status: 301, headers: { location: "/v2/payouts" }, body: "" },
      json({ deprecated: true, successor: "/v2/payouts" }),
      json({ error: "Unauthorized", id: 5 }),
      { headers: { "content-type": "text/html" }, body: "<html><title>Docs</title></html>" },
    ]) {
      const result = await run(
        { "/v2/payouts": denied, "/v1/payouts": old },
        {
          endpoints: [{ path: "/v2/payouts", query: [] }],
        },
      );
      expect(result.targets, JSON.stringify(old)).toContain("/v1/payouts");
      expect(of(result, "old_version_open"), JSON.stringify(old)).toEqual([]);
    }
  });

  it("one object is a proof where the address names its record, and nothing else without an account (D-445)", async () => {
    const at = (path: string, old: FakeAnswer) =>
      run({ [`/v2${path}`]: denied, [`/v1${path}`]: old }, { endpoints: [{ path: `/v2${path}`, query: [] }] });
    const named = await at("/orders/1001", json({ id: 1001, total: 30 }));
    expect(of(named, "old_version_open")).toMatchObject([{ path: "/v1/orders/1001", state: "confirmed" }]);
    for (const old of [
      { correlationId: "8f14e45fceea167a5a36dedd4bea2543", message: "API v1 is retired. Use /v2/orders." },
      { id: "version_retired", message: "API v1 is no longer available", docs: "https://docs.example/v2" },
      { id: "8f14e45fceea167a5a36dedd4bea2543", items: [], total: 0 },
      { id: 0, name: "Guest", guest: true },
      { id: 1002, name: "Somebody else's address" },
    ])
      expect(of(await at("/orders", json(old)), "old_version_open"), JSON.stringify(old)).toEqual([]);
  });

  it("with an account, a guest's empty page of the same names is no proof (D-445)", async () => {
    const cart = { id: 7, items: [{ sku: "A-1" }], total: 30, address: "Main Street 1" };
    const with_ = (old: unknown) =>
      run(
        { "/v2/cart": signedIn(json(cart)), "/v1/cart": json(old) },
        { endpoints: [{ path: "/v2/cart", query: [] }], accounts: [A] },
      );
    const guest = await with_({ id: 901, items: [], total: 0, address: null });
    expect(of(guest, "old_version_open")).toEqual([]);
    const open = await with_({ id: 8, items: [{ sku: "B-2" }], total: 12, address: "Side Street 2" });
    expect(of(open, "old_version_open")).toMatchObject([{ path: "/v1/cart", state: "confirmed" }]);
  });

  it("the made-up address lies beside it, not only under the version (review, 4)", async () => {
    // A page system that has an answer for every name.
    const result = await scan(
      (asked) => {
        const name = /^\/v1\/pages\/([\w-]+)$/.exec(asked)?.[1];
        return name !== undefined
          ? json({ data: [{ id: name, blocks: [1] }] })
          : asked === "/v2/pages/home"
            ? denied
            : none;
      },
      { endpoints: [{ path: "/v2/pages/home", query: [] }] },
    );
    expect(result.rows.some((row) => row.source === "control" && row.target?.startsWith("/v1/pages/"))).toBe(true);
    expect(of(result, "old_version_open")).toEqual([]);
  });

  it("an old version that the API description says is open is no Finding (review, 3)", async () => {
    const description = {
      openapi: "3.0.0",
      security: [{ bearer: [] }],
      components: { securitySchemes: { bearer: { type: "http", scheme: "bearer" } } },
      paths: { "/v2/products": { get: {} }, "/v1/products": { get: { security: [] } } },
    };
    const result = await run(
      { "/openapi.json": json(description), "/v2/products": denied, "/v1/products": records },
      { endpoints: [] },
    );
    expect(result.targets).toContain("/v1/products");
    expect(of(result, "old_version_open")).toEqual([]);
  });

  it("old versions that are down do not end the Campaign, and are not asked twice (review, 1)", async () => {
    const paths = ["orders", "payouts", "users", "plans"].map((name) => ({ path: `/v3/${name}`, query: [] }));
    const result = await scan(
      (asked) => (/^\/v[12]\//.test(asked) ? { status: 502, body: "" } : asked.startsWith("/v3/") ? denied : none),
      { endpoints: paths },
    );
    expect(result.end).toBe("checks_complete");
    expect(result.targets.filter((path) => /^\/v[12]\/[a-z]+$/.test(path))).toHaveLength(2);
    expect(result.targets).toContain("/.env");
  });

  it("without an answer to the made-up address it is not known: the check is inconclusive (review, 11)", async () => {
    const result = await scan(
      (asked) =>
        asked === "/v1/payouts" ? records : asked.startsWith("/v1/") ? null : asked === "/v2/payouts" ? denied : none,
      { endpoints: [{ path: "/v2/payouts", query: [] }] },
    );
    expect(of(result, "old_version_open")).toEqual([]);
    expect(result.state.checks.get("old_version_open")).toBe("inconclusive");
  });

  it("its answer is examined like any other: a password in it is a Finding too", async () => {
    const result = await run(
      { "/v2/users": denied, "/v1/users": json({ data: [{ id: 5, password_hash: "$2b$10$N9qo8uLOickgx2ZMRZoMye" }] }) },
      { endpoints: [{ path: "/v2/users", query: [] }] },
    );
    expect(of(result, "secret_field_exposed")).toMatchObject([{ path: "/v1/users", state: "confirmed" }]);
  });

  it("without identifiers it has to be what the account gets from the new one (D-442)", async () => {
    const settings = { theme: "dark", locale: "de", limit: 500 };
    const routes = (old: unknown) => ({ "/v2/settings": signedIn(json(settings)), "/v1/settings": json(old) });
    const options = { endpoints: [{ path: "/v2/settings", query: [] }], accounts: [A] };
    const same = await run(routes({ ...settings, theme: "light" }), options);
    expect(of(same, "old_version_open")).toMatchObject([{ path: "/v1/settings", state: "confirmed" }]);
    expect(of(await run(routes({ company: "Acme", city: "Berlin" }), options), "old_version_open")).toEqual([]);
  });

  it("an old version that is known was asked for already: its answer counts, and it is not asked for again", async () => {
    const result = await run({ "/v2/payouts": denied, "/v1/payouts": records });
    expect(of(result, "old_version_open")).toMatchObject([{ path: "/v1/payouts", state: "confirmed" }]);
    // The plain request and the repeat.
    expect(plainTargets(result).filter((path) => path === "/v1/payouts")).toHaveLength(2);
  });

  it("stays out of what the Rules exclude, of names that change something, and of its own limit", async () => {
    const paths = ["orders", "payouts", "users", "plans", "teams", "seats"].map((name) => `/v3/${name}`);
    const routes: Record<string, Route> = Object.fromEntries(paths.map((path) => [path, denied]));
    const all = await run(routes);
    const older = all.targets.filter((path) => /^\/v[12]\/[a-z]+$/.test(path));
    expect(older).toHaveLength(CAMPAIGN_SCAN_LIMITS.oldVersionsMax * 2);
    const excluded = await run(routes, { exclusions: ["/v1"] });
    expect(excluded.targets.filter((path) => path.startsWith("/v1/"))).toEqual([]);
    expect(excluded.rows.filter((row) => row.outcome === "refused")).toEqual([]);
    const passive = await run(routes, { intensity: "passive" });
    expect(passive.targets.filter((path) => /^\/v[12]\//.test(path))).toEqual([]);
  });

  it("only below the version it knows, and only where that one wants a sign-in", async () => {
    const result = await run({ "/v1/orders": denied, "/v2/offers": json({ offers: [1] }), "/v2024/plans": denied });
    expect(result.targets.filter((path) => /^\/v(?:0|2\/orders|1\/offers|2023|1\/plans)/.test(path))).toEqual([]);
    expect(result.state.checks.has("old_version_open")).toBe(false);
  });
});

describe("a session cookie without its flags (SC-16)", () => {
  const VALUE = "0f9a7c51d2e84b6f";
  const page = (cookie: string, type = "text/html"): FakeAnswer => ({
    headers: { "content-type": type, "set-cookie": cookie },
    body: "<html><title>Sign in</title></html>",
  });

  it("is reported with the name and what is missing, never with the value, once for a name (D-444)", async () => {
    const result = await run(
      {
        "/login": page(`shop_session=${VALUE}1; Path=/; HttpOnly`),
        "/account": page(`shop_session=${VALUE}2; Path=/`),
        "/admin": page(`PHPSESSID=${VALUE}3; Path=/`),
      },
      { intensity: "passive" },
    );
    expect(of(result, "session_cookie_unprotected")).toMatchObject([
      { path: "/login", state: "confirmed", evidence: { excerpt: "shop_session without Secure" } },
      { path: "/admin", state: "confirmed", evidence: { excerpt: "PHPSESSID without Secure and HttpOnly" } },
    ]);
    expect(JSON.stringify(result.findings)).not.toContain(VALUE);
  });

  it("a name that had no room at one address is reported at the next, and the account's own session is one", async () => {
    const own: CampaignAccount = { header: "cookie", value: "shop_token=made-up-session-1" };
    const answer = (guest: string) => (headers: Headers) => ({
      ...(headers.cookie === own.value ? json({ id: 7, total: 3 }) : denied),
      headers: { "set-cookie": headers.cookie === own.value ? `${own.value}; Path=/` : guest },
    });
    const result = await run(
      { "/account": answer(`guest_session=${VALUE}`), "/basket": answer("theme=dark") },
      { accounts: [own] },
    );
    expect(of(result, "session_cookie_unprotected")).toMatchObject([
      { path: "/account", evidence: { excerpt: "guest_session without Secure and HttpOnly" } },
      { path: "/basket", evidence: { excerpt: "shop_token without Secure and HttpOnly", account: "A" } },
    ]);
  });

  it("many names, a new one in each answer, are five Findings at most", async () => {
    const paths = Array.from({ length: 9 }, (_, n) => `/page${String.fromCharCode(97 + n)}`);
    const result = await run(
      Object.fromEntries(paths.map((path) => [path, page(`${path.slice(1)}_session=${VALUE}; Path=/`)])),
    );
    expect(of(result, "session_cookie_unprotected")).toHaveLength(5);
  });

  it("knows a session by its name, and what is missing", () => {
    const seen = (...cookies: string[]) => openCookies({ "set-cookie": cookies }).map((cookie) => cookie.says);
    for (const name of [
      "sid",
      "connect.sid",
      "PHPSESSID",
      "JSESSIONID",
      "ASPSESSIONIDQQTRBDTA",
      "ASP.NET_SessionId",
      "laravel_session",
      "_app_session_id",
      "sessionid",
      "userSession",
      "next-auth.session-token",
      "sb-access-token",
      "accessToken",
      "jwt",
      "auth",
      "remember_token",
      ".AspNetCore.Identity.Application",
      ".AspNetCore.Cookies",
    ])
      expect(seen(`${name}=${VALUE}`), name).toEqual([`${name} without Secure and HttpOnly`]);
    expect(seen(`sid=${VALUE}; secure`, `token=${VALUE}; HTTPONLY; Path=/`)).toEqual([
      "sid without HttpOnly",
      "token without Secure",
    ]);
    // What makes a name another one for each site or visitor is left out: it reads like a secret itself.
    expect(seen(`wordpress_logged_in_${VALUE.repeat(2)}=${VALUE}`, `SESS${VALUE.repeat(2)}=${VALUE}`)).toEqual([
      "wordpress_logged_in_* without Secure and HttpOnly",
      "SESS* without Secure and HttpOnly",
    ]);
    for (const name of [
      // Meant to be read by the page's own script.
      "csrf_token",
      "XSRF-TOKEN",
      "__RequestVerificationToken",
      // About a session, and none.
      "session_expires",
      "session_timeout",
      "session_affinity",
      "stickysession",
      "auth_method",
      "rememberLanguage",
      "session_start_time",
      "assessment_id",
      // Of tools that count visits.
      "_ga",
      "_hjSession_123",
      "ai_session",
      "optimizelySession",
      "kndctr_ABC_AdobeOrg_identity",
      "amplitude_session",
      "theme",
      "sidebar",
      "author",
    ])
      expect(seen(`${name}=${VALUE}`), name).toEqual([]);
    for (const cookie of [
      // Too short for a session.
      "logged_in=no",
      "isLoggedIn=false",
      "auth=1",
      "session=1735000000",
      // Taken away, not given.
      "sid=; Path=/",
      "sid=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
      `sid=${VALUE}; Expires=Thu, 01-Jan-1970 00:00:01 GMT`,
      `sid=${VALUE}; Max-Age=0`,
      `sid=${VALUE}; Max-Age=-1; Expires=Fri, 31 Dec 2099 00:00:00 GMT`,
      "not a cookie",
      "",
    ])
      expect(seen(cookie), cookie).toEqual([]);
    // No date that a browser reads: the cookie is given.
    expect(seen(`sid=${VALUE}; Secure; Expires=0`, `jwt=${VALUE}; Secure; Expires=-1`)).toHaveLength(2);
  });

  it("is seen on a redirect, and on an answer whose body cannot be read (review, 7)", async () => {
    const redirect = {
      status: 302,
      headers: { location: "/home", "set-cookie": `sid=${VALUE}; Secure` },
      body: "",
    };
    for (const answer of [
      redirect,
      page(`sid=${VALUE}; Secure`, "text/html; charset=ISO-8859-1"),
      page(`sid=${VALUE}; Secure`, "image/png"),
    ]) {
      const result = await run({ "/start": answer });
      expect(of(result, "session_cookie_unprotected"), JSON.stringify(answer.headers)).toMatchObject([
        { path: "/start", state: "confirmed", evidence: { excerpt: "sid without HttpOnly" } },
      ]);
    }
  });

  it("the name of a cookie with a long random part is left in the evidence (review, 10)", async () => {
    const result = await run({ "/wp": page(`wordpress_logged_in_${"0a1b2c3d".repeat(4)}=${VALUE}; Secure`) });
    expect(of(result, "session_cookie_unprotected")[0]?.evidence.excerpt).toBe(
      "wordpress_logged_in_* without HttpOnly",
    );
  });
});

describe("a personal answer in a cache that many share (SC-17)", () => {
  const statement = { id: 12, balance: 1200, currency: "EUR" };
  const kept = (headers: Record<string, string>, account = A) =>
    run(
      { "/statement": (sent) => (sent[account.header] === account.value ? json(statement, headers) : denied) },
      { accounts: [account] },
    );

  it("is reported by what the answer says of caches", async () => {
    for (const headers of [
      { "cache-control": "public, max-age=300" },
      { "cache-control": "s-maxage=60" },
      { "cache-control": 'Public, Max-Age="600"', vary: "Accept-Encoding, Origin" },
    ] as Record<string, string>[]) {
      const result = await kept(headers);
      expect(of(result, "personal_answer_cacheable"), JSON.stringify(headers)).toMatchObject([
        { path: "/statement", state: "confirmed", evidence: { account: "A", headers, excerpt: "" } },
      ]);
    }
  });

  it("is no Finding where no shared cache keeps it, or one for each user", async () => {
    for (const headers of [
      {},
      { "cache-control": "max-age=300" },
      { "cache-control": "public" },
      { "cache-control": "public, max-age=0, must-revalidate" },
      { "cache-control": "private, max-age=300" },
      { "cache-control": "public, no-store, max-age=300" },
      { "cache-control": "public, no-cache, max-age=300" },
      { "cache-control": "public, s-maxage=0, max-age=300" },
      { "cache-control": "public, max-age=300", vary: "Accept, Authorization" },
      { "cache-control": "public, max-age=300", vary: "*" },
    ] as Record<string, string>[])
      expect(of(await kept(headers), "personal_answer_cacheable"), JSON.stringify(headers)).toEqual([]);
  });

  it("another header than the account's keeps nobody apart", async () => {
    const cookie: CampaignAccount = { header: "cookie", value: "sid=made-up-session-1" };
    const headers = (vary: string) => ({ "cache-control": "public, max-age=300", vary });
    expect(of(await kept(headers("Cookie")), "personal_answer_cacheable")).toHaveLength(1);
    expect(of(await kept(headers("Authorization"), cookie), "personal_answer_cacheable")).toHaveLength(1);
    expect(of(await kept(headers("Cookie"), cookie), "personal_answer_cacheable")).toEqual([]);
  });

  it("is no Finding of an answer that strangers get as well", async () => {
    const result = await run(
      { "/offers": json({ offers: [1] }, { "cache-control": "public, max-age=300" }) },
      { accounts: [A] },
    );
    expect(of(result, "personal_answer_cacheable")).toEqual([]);
  });

  it("many of them leave room for the others: ten at most, after what is worse (D-440)", async () => {
    const paths = Array.from({ length: 16 }, (_, n) => `/part${String.fromCharCode(97 + n)}/statement`);
    const routes = Object.fromEntries(
      paths.map((path) => [path, signedIn(json(statement, { "cache-control": "public, max-age=300" }))]),
    );
    const open = (headers: Headers) =>
      /^Bearer /.test(headers.authorization ?? "") ? json({ id: 3, name: "n" }) : denied;
    const result = await run({ ...routes, "/ledger": open }, { accounts: [A] });
    expect(of(result, "personal_answer_cacheable")).toHaveLength(CAMPAIGN_SCAN_ACCOUNT_LIMITS.cacheableMax);
  });

  it("a stranger who gets the answer right after says that a cache gave it, not that any credential does", async () => {
    // A cache in front that looks at the address only.
    const cache = new Map<string, FakeAnswer>();
    const behind = signedIn(json(statement));
    const result = await run(
      {
        "/statement": (headers) => {
          const before = cache.get("/statement");
          if (before !== undefined) return before;
          const answer = behind(headers);
          if (answer.status === undefined) cache.set("/statement", answer);
          return answer;
        },
      },
      { accounts: [A] },
    );
    expect(of(result, "credential_not_checked")).toEqual([]);
    expect(result.state.checks.get("credential_not_checked")).toBe("inconclusive");
    const [finding] = of(result, "personal_answer_cacheable");
    expect(finding).toMatchObject({ path: "/statement", state: "confirmed" });
    expect(finding?.evidence).not.toHaveProperty("account");
  });

  it("finds a cache that keeps an answer for a minute, whatever was asked for in between (review, 9)", async () => {
    const paths = Array.from({ length: 80 }, (_, n) => `/offers/part${String.fromCharCode(97 + (n % 26))}${n}`);
    let keptAt = Number.NEGATIVE_INFINITY;
    const result = await scan(
      (asked, n, headers) => {
        if (asked !== "/statement") return paths.includes(asked) ? json({ offers: [1] }) : none;
        if (headers.authorization === A.value) keptAt = n;
        return n - keptAt <= 60 ? json(statement) : denied;
      },
      { endpoints: ["/statement", ...paths].map((path) => ({ path, query: [] })), accounts: [A] },
    );
    expect(of(result, "personal_answer_cacheable")).toMatchObject([{ path: "/statement" }]);
    expect(of(result, "credential_not_checked")).toEqual([]);
  });

  it("where the stranger gets no answer, nothing is known of the credential (review, 5)", async () => {
    let changed = false;
    let strangers = 0;
    const result = await scan(
      (asked, _n, headers) => {
        if (asked !== "/statement") return none;
        if (headers.authorization !== undefined) {
          changed ||= headers.authorization !== A.value;
          return json(statement);
        }
        // The first stranger after the changed copy runs into a timeout.
        return changed && strangers++ === 0 ? null : denied;
      },
      { endpoints: [{ path: "/statement", query: [] }], accounts: [A] },
    );
    expect(of(result, "credential_not_checked")).toEqual([]);
    expect(result.state.checks.get("credential_not_checked")).toBe("inconclusive");
  });

  it("a budget that ends before the stranger leaves the Finding there, unverified (review, 5)", async () => {
    const answer = (asked: string, _n: number, headers: Headers): FakeAnswer =>
      asked !== "/ledger" ? none : /^Bearer /.test(headers.authorization ?? "") ? json(statement) : denied;
    const seen = new Set<string>();
    // Slower and slower answers: at some of them the time ends right after the changed copy.
    for (let takes = 64_000; takes <= 128_000; takes += 1000) {
      const result = await scan(answer, { endpoints: [{ path: "/ledger", query: [] }], accounts: [A], takes });
      const sent = result.rows.filter((row) => row.account === "changed").length;
      const [finding] = of(result, "credential_not_checked");
      expect(finding !== undefined, `${takes}`).toBe(sent > 0);
      seen.add(finding?.state ?? "not sent");
    }
    expect(seen).toContain("unverified");
  });

  it("a cookie or a key needs no `public`: only `Authorization` keeps a shared cache away by itself (review, 12)", async () => {
    const cookie: CampaignAccount = { header: "cookie", value: "sid=made-up-session-1" };
    const key: CampaignAccount = { header: "x-api-key", value: "made-up-key-of-a-1" };
    for (const account of [cookie, key]) {
      expect(of(await kept({ "cache-control": "max-age=300" }, account), "personal_answer_cacheable")).toHaveLength(1);
      const own = { "cache-control": "max-age=300, private" };
      expect(of(await kept(own, account), "personal_answer_cacheable")).toEqual([]);
    }
  });

  it("where a stranger is still refused, a credential that was changed and accepted is what it is", async () => {
    const result = await run(
      { "/ledger": (headers) => (/^Bearer /.test(headers.authorization ?? "") ? json(statement) : denied) },
      { accounts: [A] },
    );
    expect(of(result, "credential_not_checked")).toMatchObject([{ path: "/ledger", state: "confirmed" }]);
    expect(of(result, "personal_answer_cacheable")).toEqual([]);
  });
});
