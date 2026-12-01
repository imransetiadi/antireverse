import { CAMPAIGN_MODEL_LIMITS, type CampaignExchange, canonicalCampaignPath } from "@antireverse/protocol";
import { describe, expect, it } from "vitest";
import { extractLinks, toolResult } from "../src/campaign/links.ts";

// Slice 15b, step A: the links a model may follow are the HOST's — extracted here from a response, same host only,
// canonical only — and the tool result is a fixed template around a bounded piece of the body.

const HOST = "shop.acme-shop.io";
const at = { host: HOST, path: "/catalog/" };
const html = (...links: string[]) => links.join("\n");
const paths = (body: string, headers: Record<string, string> = {}, exclusions: string[] = []) =>
  extractLinks(body, headers, at, exclusions).links.map((link) =>
    link.query === undefined
      ? link.path
      : `${link.path}?${link.query.map(([name, value]) => `${name}=${value}`).join("&")}`,
  );

describe("extractLinks", () => {
  it("takes href, src and action values, quoted or not, and resolves them against the request's path", () => {
    expect(
      paths(
        html(
          '<a href="/docs">',
          "<img src='/img/logo.png'>",
          "<form action=/search>",
          '<a HREF = "next">',
          '<a href="../up">',
        ),
      ),
    ).toEqual(["/docs", "/img/logo.png", "/search", "/catalog/next", "/up"]);
  });

  it("keeps a link to the same host only: another host, scheme, port or user is dropped and counted", () => {
    const result = extractLinks(
      html(
        `<a href="https://${HOST}/same">`,
        '<a href="https://evil.example/x">',
        '<a href="//evil.example/y">',
        `<a href="http://${HOST}/plain">`,
        `<a href="https://${HOST}:8443/port">`,
        `<a href="https://user@${HOST}/user">`,
        `<a href="https://${HOST}.evil.example/z">`,
        '<a href="javascript:alert(1)">',
        '<a href="mailto:a@b.example">',
        '<a href="data:text/html,x">',
        '<a href="\\\\evil.example\\x">',
      ),
      {},
      at,
      [],
    );
    expect(result.links).toEqual([{ path: "/same" }]);
    expect(result.dropped).toBe(10);
  });

  it("keeps canonical paths only: nothing percent-encoded, no path over 100 characters", () => {
    const result = extractLinks(
      html(
        '<a href="/a%2fb">',
        '<a href="/caf%C3%A9">',
        '<a href="/ok.html#frag">',
        `<a href="/${"p".repeat(100)}">`,
        '<a href="/sp ace">',
        '<a href="/semi;x=1">',
      ),
      {},
      at,
      [],
    );
    expect(result.links).toEqual([{ path: "/ok.html" }]);
    for (const link of result.links) expect(canonicalCampaignPath(link.path)).toBe(link.path);
  });

  it("keeps a link's query when it fits the grammar, and the path alone when it does not", () => {
    expect(
      paths(
        html(
          '<a href="/search?q=shoes&page=2">',
          '<a href="/go?to=https%3A%2F%2Fevil.example">',
          '<a href="/s?q=a+b">',
          '<a href="/t?__proto__=1">',
        ),
      ),
    ).toEqual(["/search?q=shoes&page=2", "/go", "/s", "/t"]);
  });

  it("does not offer an excluded path or one the state-change guard matches", () => {
    const result = extractLinks(
      html(
        '<a href="/admin/users">',
        '<a href="/Admin">',
        '<a href="/account/delete">',
        '<a href="/logout">',
        '<a href="/administrators">',
      ),
      {},
      at,
      ["/admin"],
    );
    expect(result.links).toEqual([{ path: "/administrators" }]);
    expect(result.dropped).toBe(4);
  });

  it("review LOW-4: the word list is applied to a link's own query too — a name or a value on it, and the link is not offered", () => {
    const result = extractLinks(
      html(
        '<a href="/api?action=delete">',
        '<a href="/account?reset=1">',
        '<a href="/api?action=view">',
        '<a href="/list?sort=Remove">',
      ),
      {},
      at,
      [],
    );
    expect(result.links).toEqual([{ path: "/api", query: [["action", "view"]] }]);
    expect(result.dropped).toBe(3);
    // A word list, not a control: what it does not match is offered.
    expect(
      paths(
        html(
          '<a href="/delete-all">',
          '<a href="/logout.php">',
          '<a href="/api/reset~">',
          '<a href="/checkout/pay-now">',
        ),
      ),
    ).toEqual(["/delete-all", "/logout.php", "/api/reset~", "/checkout/pay-now"]);
  });

  it("offers each link once, at most 20, in the order of the page", () => {
    const body = html(...Array.from({ length: 60 }, (_, i) => `<a href="/p/${i % 30}">`));
    const result = extractLinks(body, {}, at, []);
    expect(result.links).toHaveLength(CAMPAIGN_MODEL_LIMITS.linksMax);
    expect(result.links[0]).toEqual({ path: "/p/0" });
    expect(result.links[19]).toEqual({ path: "/p/19" });
  });

  it("offers a same-host Location, and never another host's", () => {
    // The gate hands the engine `same-host` or `other-host`, never the header's text; a same-host target is read
    // from the raw header by the gate's caller and given here.
    expect(extractLinks("", { location: "/login" }, at, []).links).toEqual([{ path: "/login" }]);
    expect(extractLinks("", { location: "https://evil.example/" }, at, []).links).toEqual([]);
    expect(extractLinks("", { location: "other-host" }, at, []).links).toEqual([]);
  });

  it("costs linear time on a hostile body", () => {
    const hostile = `${"<a href=".repeat(8_000)}${'"'.repeat(8_000)}${"href='".repeat(4_000)}`;
    const started = performance.now();
    extractLinks(hostile, {}, at, []);
    extractLinks("href=".repeat(13_000), {}, at, []);
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe("toolResult: the fixed template", () => {
  const NONCE = "0123456789abcdef";
  const answered: Extract<CampaignExchange, { ok: true }> = {
    ok: true,
    seq: 3,
    status: 200,
    headers: { "content-type": "text/html", server: "nginx/1.25.3" },
    body: "<h1>Catalog</h1>",
    truncated: false,
    location: null,
    withheld: false,
  };

  it("request number, status, kept headers, numbered links, then the body between two delimiter lines with the nonce", () => {
    expect(toolResult(answered, [{ path: "/docs" }, { path: "/search", query: [["q", "shoes"]] }], NONCE)).toBe(
      [
        "request 3",
        "status 200",
        "content-type: text/html",
        "server: nginx/1.25.3",
        "links (follow one with link: { seq: 3, n }):",
        "1 /docs",
        "2 /search?q=shoes",
        `<<<target-response ${NONCE}`,
        "<h1>Catalog</h1>",
        `target-response ${NONCE}>>>`,
      ].join("\n"),
    );
  });

  it("is at most 6,000 bytes whatever the response: headers 600, links 2,000, body 3,000", () => {
    const big: typeof answered = {
      ...answered,
      headers: Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`x-header-${i}`, "v".repeat(256)])),
      body: "é".repeat(60_000),
    };
    const links = Array.from({ length: 20 }, (_, i) => ({ path: `/${String(i).padStart(2, "0")}${"l".repeat(96)}` }));
    const text = toolResult(big, links, NONCE);
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.toolResultBytesMax);
    const body = text.slice(
      text.indexOf(`<<<target-response ${NONCE}\n`) + 37,
      text.lastIndexOf(`\ntarget-response ${NONCE}>>>`),
    );
    expect(Buffer.byteLength(body)).toBeLessThanOrEqual(CAMPAIGN_MODEL_LIMITS.toolResultBodyBytesMax);
    // Cut on a character boundary.
    expect(body).toMatch(/^é+$/);
    expect(text.endsWith(`target-response ${NONCE}>>>`)).toBe(true);
  });

  it("says so when the body was withheld, cut, or there was no response", () => {
    expect(toolResult({ ...answered, body: "", withheld: true }, [], NONCE)).toContain("(body withheld: not text)");
    expect(toolResult({ ...answered, truncated: true }, [], NONCE)).toContain("(response cut at the read limit)");
    expect(toolResult({ ok: false, seq: 4, error: "timeout" }, [], NONCE)).toBe("request 4\nno response (timeout)");
    expect(
      toolResult(
        { ...answered, status: 302, headers: { location: "other-host" }, location: "other-host", body: "" },
        [],
        NONCE,
      ),
    ).toContain("location: other-host");
  });
});
