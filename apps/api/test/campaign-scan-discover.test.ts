import { describe, expect, it } from "vitest";
import { bodyFacts } from "../src/campaign/body-facts.ts";
import { discoverEndpoints, endpointShape } from "../src/campaign/discover.ts";
import {
  asksSignIn,
  isAbsent,
  isMissing,
  isNeighbour,
  judgeScanFinding,
  unknownOf,
} from "../src/campaign/findings-scan.ts";
import type { GateHeld } from "../src/campaign/gate.ts";

// Slice 52: where the scanner learns endpoints, and what each of its verifiers takes for a weakness and what not.
// Pure functions of a held response; the run they are part of is campaign-scan-host.test.ts's.

const HOST = "shop.acme-shop.io";
const held = (target: string, body: string, over: Partial<GateHeld> = {}): GateHeld => ({
  method: "GET",
  target,
  status: 200,
  headers: { "content-type": "text/html; charset=utf-8" },
  body,
  withheld: false,
  truncated: false,
  location: null,
  bodyBytes: Buffer.byteLength(body),
  locationHost: null,
  facts: bodyFacts(body, HOST),
  account: null,
  cookies: [],
  foreignOrigin: false,
  ...over,
});
const json = (value: unknown, over: Partial<GateHeld> = {}) =>
  held("/v1/x", typeof value === "string" ? value : JSON.stringify(value), {
    headers: { "content-type": "application/json" },
    ...over,
  });
const paths = (from: GateHeld, redirect: string | null = null) =>
  discoverEndpoints(from, HOST, redirect).endpoints.map(({ path, query }) =>
    query === undefined ? path : `${path}?${query.map(({ name, value }) => `${name}=${value ?? ""}`).join("&")}`,
  );

describe("where endpoints are learned", () => {
  it("links of a page: this host only, no asset, each once, a script and a description apart", () => {
    const page = held(
      "/shop/",
      `<a href="/v1/orders">a</a><a href='items/7'>b</a><a href="/v1/orders">again</a>
       <a href="https://${HOST}/about?lang=en&amp;page=2">c</a><a href="https://elsewhere.example/x">d</a>
       <a href="//elsewhere.example/y">e</a><a href="http://${HOST}/plain">f</a><a href="javascript:go()">g</a>
       <a href="mailto:a@b.example">h</a><img src="/logo.png"><link href="/site.css"><script src="/app.js"></script>
       <a href="/openapi.json">i</a><a href="/a/%2e%2e/b">j</a><a href="/a%2Fb">k</a>`,
    );
    const found = discoverEndpoints(page, HOST);
    expect(paths(page)).toEqual(["/v1/orders", "/shop/items/7", "/about?lang=en&page=2", "/b"]);
    expect(found.scripts).toEqual(["/app.js"]);
    expect(found.descriptions).toEqual(["/openapi.json"]);
  });

  it("a form that asks with GET names its parameters; one that posts is left alone", () => {
    const page = held(
      "/find",
      `<form action="/search"><input name="q"><input name="page" value="1"><select name="sort"></select></form>
       <form action="/subscribe" method="post"><input name="email"></form><form><input name="near"></form>`,
    );
    // The addresses of both are seen as links too; the parameters are the first form's, and the page's own.
    expect(paths(page)).toEqual(expect.arrayContaining(["/search?q=&page=1&sort=", "/find?near="]));
    expect(paths(page).join(" ")).not.toContain("email");
  });

  it("calls in a script: what reads, with its base and its parameters filled in; what writes is no address", () => {
    const script = held(
      "/app.js",
      `const c = axios.create({ baseURL: "/api/v2" });
       c.get("/orders"); c.get(\`/orders/\${id}/items\`); c.post("/orders", x); c.delete("/orders/1");
       fetch("/v1/cart"); fetch('https://elsewhere.example/v1/x'); const r = { path: "/settings" };
       const u = "/api/users/:id";`,
      { headers: { "content-type": "text/javascript" } },
    );
    expect(paths(script)).toEqual(["/api/v2", "/api/v2/orders", "/api/v2/orders/1/items", "/v1/cart", "/api/users/1"]);
  });

  it("robots.txt, a sitemap, paths in JSON and a redirect to this host", () => {
    const text = { headers: { "content-type": "text/plain" } };
    expect(paths(held("/robots.txt", "User-agent: *\nDisallow: /old/*.html\nDisallow: /beta\nAllow: /", text))).toEqual(
      ["/old/", "/beta"],
    );
    // A page for every path is no robots.txt.
    expect(paths(held("/robots.txt", "Disallow: /beta"))).toEqual([]);
    const map = `<urlset><url><loc>https://${HOST}/news?id=4&amp;p=1</loc></url><url><loc>https://x.example/</loc></url></urlset>`;
    expect(paths(held("/sitemap.xml", map, { headers: { "content-type": "application/xml" } }))).toEqual([
      "/news?id=4&p=1",
    ]);
    expect(paths(json({ self: "/v1/orders/4", next: `https://${HOST}/v1/orders/5` }))).toEqual(
      expect.arrayContaining(["/v1/orders/4"]),
    );
    expect(paths(held("/", "", { status: 302 }), "/home")).toEqual(["/home"]);
  });

  it("nothing of a withheld body, and bounded on a hostile one", () => {
    expect(paths(held("/", '<a href="/x">', { withheld: true }))).toEqual([]);
    const started = Date.now();
    for (const body of [
      '<a href="'.repeat(60_000),
      `<form ${"a ".repeat(250_000)}`,
      `fetch(${"(".repeat(500_000)}`,
      `<a href="/${"x/".repeat(200_000)}">`,
      '"/api/v1/'.repeat(50_000),
    ])
      expect(discoverEndpoints(held("/", body, { facts: null }), HOST).endpoints.length).toBeLessThanOrEqual(200);
    expect(Date.now() - started).toBeLessThan(10_000);
  });

  it("two records are one shape, and so are two values of one parameter", () => {
    expect(endpointShape("/v1/orders/17/items/3")).toBe(endpointShape("/v1/orders/18/items/9"));
    expect(endpointShape("/v1/users/9f1c2d3e-0000-4000-8000-000000000001")).toBe("/v1/users/{}");
    expect(endpointShape("/v1/orders/latest")).not.toBe(endpointShape("/v1/orders/17"));
    expect(endpointShape("/s", ["b", "a"])).toBe(endpointShape("/s", ["a", "b"]));
  });
});

describe("what counts as a weakness", () => {
  const secured = { secured: true };

  it("a declared sign-in that is not asked for: data, and neither a refusal in disguise nor a health check", () => {
    const data = { id: 4, total: 12 };
    expect(judgeScanFinding("declared_auth_missing", json(data), secured)).toMatchObject({ status: 200, excerpt: "" });
    expect(judgeScanFinding("declared_auth_missing", json(data))).toBeNull();
    expect(judgeScanFinding("declared_auth_missing", json(data, { status: 401 }), secured)).toBeNull();
    expect(judgeScanFinding("declared_auth_missing", json({ error: "unauthorized" }), secured)).toBeNull();
    expect(judgeScanFinding("declared_auth_missing", json([]), secured)).toBeNull();
    expect(judgeScanFinding("declared_auth_missing", json(data, { target: "/v1/health" }), secured)).toBeNull();
    expect(judgeScanFinding("declared_auth_missing", held("/v1/x", "<h1>Welcome</h1>"), secured)).toBeNull();
  });

  it("an error of a database, by its own words, and only those words are kept", () => {
    const body = 'error: unterminated quoted string at or near "\'" in SELECT secret FROM t WHERE a = 1';
    const found = judgeScanFinding("database_error", json(body, { status: 500 }));
    expect(found?.excerpt).toBe("unterminated quoted string at or near");
    expect(judgeScanFinding("database_error", json({ help: "How to write SQL" }))).toBeNull();
  });

  it("stack traces of several languages at an error status; a page that shows one as text is none", () => {
    for (const body of [
      'Traceback (most recent call last):\n  File "/app/x.py", line 4',
      "java.lang.IllegalStateException\n\tat com.acme.Orders.find(Orders.java:41)",
      JSON.stringify({ stack: "Error: x\n    at find (/srv/app/orders.js:12:7)" }),
      "goroutine 1 [running]:\nmain.main()",
    ]) {
      expect(judgeScanFinding("stack_trace", json(body, { status: 500 })), body.slice(0, 30)).not.toBeNull();
      expect(judgeScanFinding("stack_trace", json(body)), body.slice(0, 30)).toBeNull();
    }
  });

  it("a server error is the value's fault at 500 and 502, not when the target is busy", () => {
    const at = (status: number) => judgeScanFinding("unhandled_error", json("{}", { status }));
    expect([500, 502].map(at).every((found) => found !== null)).toBe(true);
    expect([200, 400, 404, 503, 504].map(at)).toEqual([null, null, null, null, null]);
  });

  it("neighbouring records: two different ones of one kind, and none for a number that no record has", () => {
    const one = json({ id: 4, owner: "a", total: 1 });
    expect(isNeighbour(one, json({ id: 5, owner: "b", total: 9 }))).toBe(true);
    // The same answer for every number, another kind of answer, and an error with status 200.
    expect(isNeighbour(one, json({ id: 4, owner: "a", total: 1 }))).toBe(false);
    expect(isNeighbour(one, json({ message: "hello", code: 1 }))).toBe(false);
    expect(isNeighbour(one, json({ error: "not found" }))).toBe(false);
    expect(isAbsent(one, json({ error: "not found" }, { status: 404 }))).toBe(true);
    expect(isAbsent(one, json({ id: 987654321, owner: "c", total: 0 }))).toBe(false);
  });

  it("a page the target does not have: 404, or what it says of any made-up path", () => {
    const shell = held("/airverse-0", `<div id=app></div>${"x".repeat(2000)}`);
    expect(isMissing(json({}, { status: 404 }), null)).toBe(true);
    expect(isMissing(held("/orders", shell.body), unknownOf(shell))).toBe(true);
    expect(isMissing(held("/orders", `${shell.body} nonce=1234`), unknownOf(shell))).toBe(true);
    expect(isMissing(held("/orders", `<h1>Orders</h1>${"y".repeat(9000)}`), unknownOf(shell))).toBe(false);
    // A made-up path that is refused says nothing about another that is refused.
    expect(isMissing(json({}, { status: 401 }), unknownOf(json({}, { status: 401 })))).toBe(false);
  });

  it("a request for a sign-in: 401, 403, or a redirect to a page to sign in", () => {
    expect(asksSignIn(json({}, { status: 401 }), null)).toBe(true);
    expect(asksSignIn(held("/a", "", { status: 302 }), "/login")).toBe(true);
    expect(asksSignIn(held("/a", "", { status: 302 }), "/a/")).toBe(false);
    expect(asksSignIn(held("/a", "", { status: 302 }), null)).toBe(false);
  });
});
