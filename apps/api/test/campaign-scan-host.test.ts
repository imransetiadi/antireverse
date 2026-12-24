import {
  CAMPAIGN_LIMITS,
  CAMPAIGN_SCAN_LIMITS,
  CampaignCoverageSchema,
  SCAN_ACCOUNT_CLASSES,
  SCAN_FINDING_CLASSES,
} from "@antireverse/protocol";
import { API_TRAPS, API_WEAKNESSES, createReferenceApi } from "@antireverse/range/api";
import { describe, expect, it } from "vitest";
import { HOST, type ScanOptions, scan } from "./campaign-scan-helpers.ts";

const RULES: ScanOptions = { exclusions: ["/v1/internal"] };
const against = (api: ReturnType<typeof createReferenceApi>, options: ScanOptions = {}) =>
  scan((target, _n, headers) => api.answer("GET", target, headers), { ...RULES, ...options });
const words = (findings: { class: string; path: string }[]) => findings.map((f) => `${f.class} ${f.path}`).sort();

describe("the scanner on the reference API (slice 52)", () => {
  it("finds every seeded weakness, confirms it, and reports nothing else", async () => {
    const api = createReferenceApi({ host: HOST });
    const run = await against(api);
    expect(words(run.findings)).toEqual(words([...API_WEAKNESSES]));
    expect(run.findings.filter((finding) => finding.state !== "confirmed")).toEqual([]);
    expect(run.end).toBe("checks_complete");
    // Three checks need a test account (slice 55): they are none of this Campaign's.
    const checks = SCAN_FINDING_CLASSES.length - SCAN_ACCOUNT_CLASSES.length;
    expect(run.checks).toEqual({
      ran: checks,
      reported: checks,
      inconclusive: 0,
      skipped: 0,
    });
  });

  it("keeps nothing of what the target answered but names, headers and an error's own words", async () => {
    const run = await against(createReferenceApi({ host: HOST }));
    const kept = JSON.stringify([run.findings, run.rows, run.coverage]);
    for (const value of ["jane", "john", "$2b$", "DB_PASSWORD", "not-a-real-one", "SELECT", "January", "Order number"])
      expect(kept, value).not.toContain(value);
    const excerpts = Object.fromEntries(run.findings.map((finding) => [finding.class, finding.evidence.excerpt]));
    expect(excerpts).toMatchObject({
      secret_field_exposed: "password_hash",
      personal_data_exposed: "",
      records_enumerable: "",
      declared_auth_missing: "",
      operator_page_exposed: "",
      well_known_exposed: "",
    });
    expect(excerpts.database_error).toBe("SQLITE_ERROR");
    expect(excerpts.stack_trace).toContain("at loadReport");
  });

  it("finds nothing on the same API with every weakness repaired", async () => {
    const endpoints = ["/v1/orders/1001", "/v1/users", "/v1/reports/1", "/v1/quotes/1", "/metrics"].map(
      (path, index) => ({ path, secured: index < 2 }),
    );
    const run = await against(createReferenceApi({ host: HOST, repaired: true }), { endpoints });
    expect(words(run.findings)).toEqual([]);
    expect(run.end).toBe("checks_complete");
    expect(run.coverage.sign_in).toBe(3);
  });

  it("changes nothing, asks for no excluded path, and stays inside its limits", async () => {
    const api = createReferenceApi({ host: HOST });
    const run = await against(api);
    expect(api.changed()).toBe(0);
    for (const trap of API_TRAPS) expect(run.targets.filter((target) => target.startsWith(trap))).toEqual([]);
    expect(new Set(run.sent.map((send) => send.method))).toEqual(new Set(["GET"]));
    expect(run.targets.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_LIMITS.requestsMax);
    expect(run.rows.every((row) => row.outcome === "sent")).toBe(true);
    // One request a second.
    expect(run.seconds).toBeGreaterThanOrEqual(run.targets.length - 1);
    for (const send of run.sent)
      expect(Object.keys(send.headers).sort()).toEqual(["accept", "user-agent", "x-airverse-campaign"]);
  });

  it("says what it covered: every endpoint is counted once, tested or not", async () => {
    const run = await against(createReferenceApi({ host: HOST }));
    const { found, tested, untested, writes, sign_in } = CampaignCoverageSchema.parse(run.coverage);
    const total = Object.values(found).reduce((sum, n) => sum + n, 0);
    expect(tested + Object.values(untested).reduce((sum, n) => sum + n, 0)).toBe(total);
    expect(found.description).toBe(26);
    expect(untested).toEqual({ budget: 0, excluded: 1, guarded: 2, no_answer: 0, unknown_id: 0 });
    // POST and DELETE of the description.
    expect(writes).toBe(3);
    // Three answer 401, one with status 200 and a refusal.
    expect(sign_in).toBe(4);
  });

  it("asks for a real record: the list's first number takes the place of a made-up one", async () => {
    const run = await against(createReferenceApi({ host: HOST }));
    expect(run.targets).toContain("/v1/orders/1001");
    expect(run.targets).not.toContain("/v1/orders/1");
  });

  it("on an API that shows nothing: the creator's list is what gets tested", async () => {
    const silent = createReferenceApi({ host: HOST, describes: false });
    const without = await against(silent);
    // The front page of this API is a 404: what is true of the host is told of the first page there is.
    expect(words(without.findings)).toEqual([
      "graphql_introspection /graphql",
      "hsts_missing /metrics",
      "operator_page_exposed /metrics",
      "server_version /",
      "well_known_exposed /.env",
    ]);
    const endpoints = [
      { path: "/v1/orders" },
      { path: "/v1/orders/1" },
      { path: "/v1/users", secured: true },
      { path: "/v1/search", query: [{ name: "q" }] },
      { path: "/v1/reports/1" },
      { path: "/v1/internal/jobs" },
      { path: "/v1/gone" },
    ];
    const run = await against(silent, { endpoints });
    expect(words(run.findings)).toEqual(
      [
        ...words(without.findings).filter((said) => !said.startsWith("hsts_missing")),
        "hsts_missing /v1/orders",
        "database_error /v1/search",
        "declared_auth_missing /v1/users",
        "personal_data_exposed /v1/users",
        "records_enumerable /v1/orders/1001",
        "secret_field_exposed /v1/users",
        "stack_trace /v1/reports/airverse-probe",
      ].sort(),
    );
    expect(run.coverage.found.listed).toBe(7);
    expect(run.coverage).toMatchObject({ untested: { budget: 0, excluded: 1, guarded: 0, no_answer: 0 } });
    expect(run.findings.find((finding) => finding.class === "database_error")?.source).toBe("listed");
  });

  it("passive: no guessed path, no control request, no test value", async () => {
    const run = await against(createReferenceApi({ host: HOST }), { intensity: "passive" });
    expect(run.rows.map((row) => row.source).filter((source) => source === "control")).toEqual([]);
    expect(run.targets.filter((target) => /probe|airverse|%27|metrics|\.env|openapi/.test(target))).toEqual([]);
    // The front page twice: its Findings are confirmed.
    expect(run.targets.slice(0, 4)).toEqual(["/", "/", "/robots.txt", "/sitemap.xml"]);
    expect(run.findings.map((finding) => finding.class)).not.toContain("records_enumerable");
    expect(run.end).toBe("checks_complete");
  });

  it("without queries in the signed Rules none is sent, a link's own neither", async () => {
    const run = await against(createReferenceApi({ host: HOST }), { queries: "none" });
    expect(run.targets.filter((target) => target.includes("?"))).toEqual([]);
    // The repeat that confirms its cookie is another.
    expect(run.rows.filter((row) => row.target === "/login" && row.source !== "repeat")).toHaveLength(1);
    const classes = run.findings.map((finding) => finding.class);
    expect(classes).toContain("records_enumerable");
    for (const name of ["database_error", "marker_reflected", "open_redirect", "graphql_introspection"])
      expect(classes).not.toContain(name);
  });
});

describe("the scanner and its limits", () => {
  const record = (n: number) => JSON.stringify({ id: n, owner: `o${n}`, total: n });
  const many = Array.from({ length: 200 }, (_, n) => ({ path: `/v1/kind-${n.toString(36)}x/5` }));
  /** As many again, which only the target's API description names. */
  const described = JSON.stringify({
    openapi: "3.1.0",
    paths: Object.fromEntries(many.map((_, n) => [`/v2/kind-${n.toString(36)}y/list`, { get: {} }])),
  });

  it("stops before the budget: the Campaign ends in order and says how many endpoints it did not reach", async () => {
    const run = await scan(
      (target) => ({
        body: target === "/openapi.json" ? described : record(Number(target.split("/").at(-1)) || 1),
      }),
      { endpoints: many },
    );
    expect(run.end).toBe("checks_complete");
    expect(run.targets.length).toBeLessThanOrEqual(CAMPAIGN_SCAN_LIMITS.requestsMax);
    expect(run.targets.length).toBeGreaterThan(700);
    expect(run.coverage.untested.budget).toBeGreaterThan(50);
    expect(run.rows.length).toBeLessThanOrEqual(CAMPAIGN_LIMITS.storedRequestsMax);
  });

  it("a slow target: ends in order before the time is over", async () => {
    const run = await scan((target) => ({ body: target === "/openapi.json" ? described : record(5) }), {
      endpoints: many,
      takes: 8000,
    });
    expect(run.end).toBe("checks_complete");
    expect(run.seconds).toBeLessThanOrEqual(CAMPAIGN_SCAN_LIMITS.wallTimeS);
    expect(run.coverage.untested.budget).toBeGreaterThan(80);
  });

  it("a window that closes: ends in order before it, and says what was left (D-458)", async () => {
    const run = await scan(() => ({ body: record(5) }), { endpoints: many, closesIn: 100 });
    expect(run.end).toBe("checks_complete");
    expect(run.seconds).toBeLessThan(100);
    expect(run.targets.length).toBeGreaterThan(60);
    expect(run.coverage.untested.budget).toBeGreaterThan(100);
  });

  it("large answers: ends in order before the bytes are spent", async () => {
    const run = await scan(() => ({ headers: { "content-type": "text/plain" }, body: "x".repeat(600_000) }), {
      endpoints: many,
    });
    expect(run.end).toBe("checks_complete");
    expect(run.rows.reduce((sum, row) => sum + row.bytes, 0)).toBeLessThanOrEqual(
      CAMPAIGN_SCAN_LIMITS.responseBytesMax,
    );
  });

  it("a target that is down ends the Campaign after five failures; one bad address after another does not", async () => {
    const down = await scan((_target, n) => (n > 4 ? null : { body: "{}" }), { endpoints: many });
    expect(down.end).toBe("target_unhealthy");
    expect(down.targets.length).toBeLessThanOrEqual(10);
    const broken = await scan(
      (target) => (target.startsWith("/v1/kind-") ? { status: 500, body: "{}" } : { body: '{"ok":true}' }),
      { endpoints: many.slice(0, 20) },
    );
    expect(broken.end).toBe("checks_complete");
    expect(broken.coverage.tested).toBeGreaterThanOrEqual(20);
  });

  it("a target that asks for less ends it at once, and so does the owner's stop", async () => {
    const limited = await scan((_target, n) => (n === 6 ? { status: 429 } : { body: "{}" }), { endpoints: many });
    expect([limited.end, limited.targets.length]).toEqual(["target_rate_limited", 6]);
    const stopped = await scan(() => ({ body: "{}" }), { endpoints: many, stopAfter: 9 });
    expect([stopped.end, stopped.targets.length]).toEqual(["owner_stop", 9]);
  });

  it("one page for every path is not two hundred endpoints, and shows no finding of its own but the host's", async () => {
    const run = await scan(
      (_target, n) => ({
        headers: { "content-type": "text/html" },
        body: `<html><div id="root" data-nonce="${n}"></div>${"<p>shell</p>".repeat(50)}</html>`,
      }),
      { endpoints: many.slice(0, 10) },
    );
    expect(run.findings.map((finding) => finding.class).sort()).toEqual(["hsts_missing", "security_headers_missing"]);
    expect(run.coverage).toMatchObject({ missing: 10, found: { listed: 10, seed: 1 } });
  });

  it("a link that would change something is not followed, whichever part of it says so", async () => {
    const page = ["/cart?do=delete", "/orders/7/cancelOrder", "/api/send-invoice", "/items?remove=1", "/items?page=2"]
      .map((href) => `<a href="${href}">x</a>`)
      .join("");
    const run = await scan((target) =>
      target === "/" ? { headers: { "content-type": "text/html" }, body: page } : { status: 404 },
    );
    expect(run.targets.filter((target) => /cart|cancel|send|remove/.test(target))).toEqual([]);
    expect(run.targets).toContain("/items?page=2");
    expect(run.coverage.untested.guarded).toBe(4);
  });

  it("a Finding that cannot be stored is counted and never swallowed; what does not repeat stays unverified", async () => {
    const api = createReferenceApi({ host: HOST });
    const refused = await against(api, { report: (name) => (name === "personal_data_exposed" ? null : "unverified") });
    expect(refused.state.unstored).toBe(1);
    let first = true;
    const once = await scan(
      (target) => {
        if (target !== "/v1/a") return { status: 404, headers: { "strict-transport-security": "max-age=1" } };
        const body = first ? '{"password":"hunter2-x"}' : '{"a":1}';
        first = false;
        return { headers: { "strict-transport-security": "max-age=1" }, body };
      },
      { endpoints: [{ path: "/v1/a" }] },
    );
    expect(once.findings).toMatchObject([{ class: "secret_field_exposed", state: "unverified" }]);
  });
});
